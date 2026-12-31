//! End-to-end tests. Each test starts the portal, DoH, and the UDP and TCP DNS
//! listeners on 127.0.0.1 with a mock upstream, then talks to them over real sockets.

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use wdns_core::dns::{self, answers, query, TYPE_A};
use wdns_core::multi::MultiIndex;
use wdns_hosted::cache::DnsCache;
use wdns_hosted::config::{BlockedNetworks, Config, Secret};
use wdns_hosted::custom_lists::{CustomListManager, FetchFn};
use wdns_hosted::dns_server::{serve_tcp, serve_udp};
use wdns_hosted::engine::Engine;
use wdns_hosted::http::{router, AppState};
use wdns_hosted::store::Store;
use wdns_hosted::upstream::UpstreamClient;

const EXAMPLE: [u8; 4] = [93, 184, 216, 34];
/// How long a silent listener is given before the test takes silence as the answer.
const SILENCE: Duration = Duration::from_millis(800);

/// Mock upstream: `rebind.example` resolves to a private address, every other name to EXAMPLE.
async fn spawn_upstream() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let wire = &buf[..len];
            let name = dns::question(wire).map(|q| q.name).unwrap_or_default();
            let ip = if name == "rebind.example" { [192, 168, 1, 5] } else { EXAMPLE };
            let _ = socket.send_to(&a_reply(wire, ip), peer).await;
        }
    });
    addr
}

/// The query with one A answer appended, so the question stays at offset 12.
fn a_reply(wire: &[u8], ip: [u8; 4]) -> Vec<u8> {
    let mut out = wire.to_vec();
    out[2] |= 0x80;
    out[6..8].copy_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
    out.extend_from_slice(&ip);
    out
}

fn test_config(upstream: SocketAddr) -> Config {
    Config {
        data_dir: PathBuf::from("unused"),
        index_path: PathBuf::from("unused"),
        catalog_path: None,
        exceptions_path: None,
        http_addr: "127.0.0.1:0".parse().unwrap(),
        dns_addr: None,
        dot_addr: None,
        dot_cert: None,
        dot_key: None,
        dns_host: "d.wdns.app".into(),
        portal_host: "my.wdns.app".into(),
        public_ipv4: Some("203.0.113.10".into()),
        public_ipv6: None,
        trust_proxy: false,
        invite_code: None,
        admin_token: None,
        linked_ip_ttl_secs: wdns_hosted::config::DEFAULT_LINK_TTL,
        blocked_cidrs: Default::default(),
        cache_max_entries: 1000,
        upstream_test_addr: Some(upstream),
        cluster_addr: None,
        cluster_secret_path: None,
        primary: None,
        node_addr: None,
    }
}

struct Harness {
    http: SocketAddr,
    dns: SocketAddr,
    state: Arc<AppState>,
}

struct Made {
    id: String,
    admin: String,
    link: String,
}

impl Harness {
    async fn start() -> Self {
        Self::start_with_custom_lists(Arc::new(CustomListManager::in_memory())).await
    }

    async fn start_with_custom_lists(custom_lists: Arc<CustomListManager>) -> Self {
        Self::configured(custom_lists, |_| {}).await
    }

    async fn configured(custom_lists: Arc<CustomListManager>, setup: impl FnOnce(&mut Config)) -> Self {
        let upstream = spawn_upstream().await;
        let mut config = test_config(upstream);
        setup(&mut config);
        let store = Arc::new(Store::open_in_memory().unwrap());
        let index = MultiIndex::from_lists(1, 0, &[("hagezi-pro", "ads.example.com\n")]).unwrap();
        let engine = Arc::new(
            Engine::new(
                store.clone(),
                index,
                Arc::new(DnsCache::new(1000)),
                Arc::new(UpstreamClient::new(Some(upstream))),
                config.load_exceptions().unwrap(),
                config.dns_host.clone(),
            )
            .with_custom_lists(custom_lists),
        );
        let catalog = config.load_catalog().unwrap();
        let state = Arc::new(AppState::new(config, catalog, store.clone(), engine.clone()));

        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http = web.local_addr().unwrap();
        let app = router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(web, app).await.unwrap() });

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(dns).await.unwrap();
        tokio::spawn(serve_udp(udp, store.clone(), engine.clone(), state.dns_limiter.clone()));
        tokio::spawn(serve_tcp(tcp, store, engine, state.dns_limiter.clone()));
        Self { http, dns, state }
    }

    async fn create(&self, name: &str) -> Made {
        let r = call(self.http, "POST", "/api/profiles", None, Some(json!({ "name": name }))).await;
        assert_eq!(r.status, 201);
        let v = r.json();
        Made { id: text(&v["id"]), admin: text(&v["admin_token"]), link: text(&v["link_token"]) }
    }
}

fn text(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn addrs(wire: &[u8]) -> Vec<IpAddr> {
    answers(wire).expect("a DNS answer").addresses
}

struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("a JSON body")
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }
}

async fn raw(addr: SocketAddr, method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: test\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
    for (name, value) in headers {
        write!(req, "{name}: {value}\r\n").unwrap();
    }
    req.push_str("\r\n");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let split = loop {
        match timeout(Duration::from_secs(10), stream.read(&mut chunk)).await.unwrap() {
            Ok(0) => panic!("EOF before end of headers"),
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
            }
            Err(e) => panic!("header read failed: {e}"),
        }
    };
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let content_len: Option<usize> = head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok())?
    });
    let body_start = split + 4;
    if let Some(expected) = content_len {
        while raw.len() - body_start < expected {
            let n = timeout(Duration::from_secs(10), stream.read(&mut chunk)).await.unwrap().unwrap();
            assert!(n > 0, "EOF before full Content-Length body");
            raw.extend_from_slice(&chunk[..n]);
        }
    } else {
        match timeout(Duration::from_secs(10), stream.read_to_end(&mut raw)).await.unwrap() {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(e) => panic!("body read failed: {e}"),
        }
    }
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    Reply { status, head, body: raw[body_start..].to_vec() }
}

async fn call(addr: SocketAddr, method: &str, target: &str, bearer: Option<&str>, body: Option<Value>) -> Reply {
    let auth = bearer.map(|token| format!("Bearer {token}"));
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(auth) = auth.as_deref() {
        headers.push(("Authorization", auth));
    }
    let payload = match body {
        Some(value) => {
            headers.push(("Content-Type", "application/json"));
            value.to_string().into_bytes()
        }
        None => Vec::new(),
    };
    raw(addr, method, target, &headers, &payload).await
}

async fn doh_post(addr: SocketAddr, path: &str, wire: &[u8]) -> Reply {
    raw(addr, "POST", path, &[("Content-Type", "application/dns-message")], wire).await
}

async fn doh_get(addr: SocketAddr, path: &str, wire: &[u8]) -> Reply {
    let target = format!("{path}?dns={}", URL_SAFE_NO_PAD.encode(wire));
    raw(addr, "GET", &target, &[], &[]).await
}

/// One UDP query, or None if the listener stays silent.
async fn udp_ask(dns: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(wire, dns).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (len, _) = timeout(SILENCE, socket.recv_from(&mut buf)).await.ok()?.ok()?;
    Some(buf[..len].to_vec())
}

/// One TCP query, or None if the listener closes without answering.
async fn tcp_ask(dns: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
    let mut stream = TcpStream::connect(dns).await.ok()?;
    let mut framed = u16::try_from(wire.len()).ok()?.to_be_bytes().to_vec();
    framed.extend_from_slice(wire);
    stream.write_all(&framed).await.ok()?;
    let mut len = [0u8; 2];
    timeout(SILENCE, stream.read_exact(&mut len)).await.ok()?.ok()?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
    timeout(SILENCE, stream.read_exact(&mut reply)).await.ok()?.ok()?;
    Some(reply)
}

#[tokio::test]
async fn portal_pages_health_and_catalog_are_served() {
    let h = Harness::start().await;

    let page = call(h.http, "GET", "/", None, None).await;
    assert_eq!(page.status, 200);
    assert_eq!(page.header("content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(page.header("cache-control"), Some("no-cache"));
    assert_eq!(page.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(page.header("referrer-policy"), Some("no-referrer"));
    assert!(String::from_utf8_lossy(&page.body).contains("<html"));

    let css = call(h.http, "GET", "/style.css", None, None).await;
    assert_eq!(css.header("content-type"), Some("text/css; charset=utf-8"));
    let js = call(h.http, "GET", "/app.js", None, None).await;
    assert_eq!(js.header("content-type"), Some("application/javascript; charset=utf-8"));

    let health = call(h.http, "GET", "/health", None, None).await;
    assert_eq!(health.status, 200);
    assert_eq!(health.json()["ok"], true);
    assert_eq!(health.json()["lists"], 1);

    let info = call(h.http, "GET", "/api/info", None, None).await;
    assert_eq!(info.status, 200);
    assert_eq!(info.json()["dns_host"], "d.wdns.app");
    assert_eq!(info.json()["invite_required"], false);
    assert_eq!(call(h.http, "POST", "/api/admin/profiles/abc123/suspend", None, None).await.status, 404);
    let catalog = info.json()["catalog"].as_array().unwrap().clone();
    let pro = catalog.iter().find(|l| l["id"] == "hagezi-pro").expect("hagezi-pro in catalog");
    assert_eq!(pro["domains"], 1);
    let tif = catalog.iter().find(|l| l["id"] == "hagezi-tif").expect("hagezi-tif in catalog");
    assert_eq!(tif["domains"], 0);
}

#[tokio::test]
async fn profiles_need_the_admin_bearer_token() {
    let h = Harness::start().await;
    let m = h.create("Kids").await;
    let path = format!("/api/profiles/{}", m.id);

    let r = call(h.http, "GET", &path, Some(&m.admin), None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["config"]["name"], "Kids");
    assert_eq!(r.json()["endpoints"]["doh"], format!("https://d.wdns.app/{}", m.id));
    assert_eq!(r.json()["endpoints"]["link_url"], Value::Null);

    let anonymous = call(h.http, "GET", &path, None, None).await;
    assert_eq!(anonymous.status, 401);
    assert_eq!(anonymous.json()["error"], "Unauthorized.");
    assert_eq!(call(h.http, "GET", &path, Some(&m.link), None).await.status, 401, "the link token is not an admin token");
    assert_eq!(call(h.http, "GET", "/api/profiles/zzzzzz", Some(&m.admin), None).await.status, 401);
}

#[tokio::test]
async fn doh_blocks_resolves_and_answers_the_self_test_over_get_and_post() {
    let h = Harness::start().await;
    let m = h.create("Home").await;
    let base = format!("/{}", m.id);
    let ads = query(1, "ads.example.com", TYPE_A);

    let post = doh_post(h.http, &base, &ads).await;
    assert_eq!(post.status, 200);
    assert_eq!(post.header("content-type"), Some("application/dns-message"));
    assert_eq!(post.header("cache-control"), Some("no-store"));
    assert_eq!(addrs(&post.body), [ip("0.0.0.0")]);
    assert_eq!(addrs(&doh_get(h.http, &base, &ads).await.body), [ip("0.0.0.0")]);

    let check = doh_post(h.http, &base, &query(2, "check.wdns.app", TYPE_A)).await;
    assert_eq!(addrs(&check.body), [ip("192.0.2.53")]);
    let example = query(3, "example.com", TYPE_A);
    assert_eq!(addrs(&doh_post(h.http, &base, &example).await.body), [ip("93.184.216.34")]);
    assert_eq!(addrs(&doh_get(h.http, &base, &example).await.body), [ip("93.184.216.34")]);

    let rebind = query(4, "rebind.example", TYPE_A);
    assert_eq!(addrs(&doh_post(h.http, &base, &rebind).await.body), [ip("0.0.0.0")], "private answers to public names are blocked");

    let with_device = doh_post(h.http, &format!("/{}/apple-tv", m.id), &example).await;
    assert_eq!(addrs(&with_device.body), [ip("93.184.216.34")]);
    let dns_prefixed = doh_post(h.http, &format!("/dns-query/{}", m.id), &ads).await;
    assert_eq!(addrs(&dns_prefixed.body), [ip("0.0.0.0")]);

    assert_eq!(doh_post(h.http, "/zzzzzz", &ads).await.status, 404, "unknown profile");
    assert_eq!(doh_post(h.http, "/NOPE", &ads).await.status, 404, "malformed profile id");
    assert_eq!(doh_post(h.http, &base, &[]).await.status, 400);
    assert_eq!(doh_post(h.http, &base, &vec![0u8; 5000]).await.status, 413);
    assert_eq!(raw(h.http, "GET", &format!("{base}?dns=***"), &[], &[]).await.status, 400);
}

#[tokio::test]
async fn pausing_unblocks_and_resuming_blocks_again() {
    let h = Harness::start().await;
    let m = h.create("Pause").await;
    let base = format!("/{}", m.id);
    let pause_path = format!("/api/profiles/{}/pause", m.id);
    let ads = query(1, "ads.example.com", TYPE_A);
    assert_eq!(addrs(&doh_post(h.http, &base, &ads).await.body), [ip("0.0.0.0")]);

    assert_eq!(call(h.http, "POST", &pause_path, None, Some(json!({ "seconds": 3600 }))).await.status, 401);
    let paused = call(h.http, "POST", &pause_path, Some(&m.admin), Some(json!({ "seconds": 3600 }))).await;
    assert_eq!(paused.status, 200);
    assert!(paused.json()["paused_until"].as_u64().unwrap() > 0);
    assert_eq!(addrs(&doh_post(h.http, &base, &ads).await.body), [ip("93.184.216.34")]);

    let resumed = call(h.http, "POST", &pause_path, Some(&m.admin), Some(json!({ "seconds": 0 }))).await;
    assert_eq!(resumed.json()["paused_until"], 0);
    assert_eq!(addrs(&doh_post(h.http, &base, &ads).await.body), [ip("0.0.0.0")]);
}

#[tokio::test]
async fn patch_cleans_rules_and_explain_reports_them() {
    let h = Harness::start().await;
    let m = h.create("Rules").await;
    let path = format!("/api/profiles/{}", m.id);
    let base = format!("/{}", m.id);
    let ads = query(1, "ads.example.com", TYPE_A);

    let patch = json!({ "allowed": ["ads.example.com"], "blocked": ["tracker.example", "exa mple.com"] });
    let r = call(h.http, "PATCH", &path, Some(&m.admin), Some(patch)).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["invalid_domains"], json!(["exa mple.com"]));
    assert_eq!(r.json()["config"]["blocked"], json!(["tracker.example"]));

    assert_eq!(addrs(&doh_post(h.http, &base, &ads).await.body), [ip("93.184.216.34")]);

    let explain = format!("/api/profiles/{}/explain?domain=ads.example.com", m.id);
    let allowed = call(h.http, "GET", &explain, Some(&m.admin), None).await;
    assert_eq!(allowed.json()["reason"], "user-allow");
    assert_eq!(allowed.json()["action"], "allowed");
    let tracker = format!("/api/profiles/{}/explain?domain=tracker.example", m.id);
    assert_eq!(call(h.http, "GET", &tracker, Some(&m.admin), None).await.json()["reason"], "user-block");
    assert_eq!(call(h.http, "GET", &explain, None, None).await.status, 401);
}

#[tokio::test]
async fn query_log_is_opt_in_records_device_labels_and_clears_when_disabled() {
    let h = Harness::start().await;
    let m = h.create("Logs").await;
    let logs = format!("/api/profiles/{}/logs", m.id);
    let ads = query(1, "ads.example.com", TYPE_A);

    let off = call(h.http, "GET", &logs, Some(&m.admin), None).await;
    assert_eq!(off.json(), json!({ "enabled": false, "entries": [] }));

    let path = format!("/api/profiles/{}", m.id);
    let on = call(h.http, "PATCH", &path, Some(&m.admin), Some(json!({ "log_enabled": true }))).await;
    assert_eq!(on.status, 200);
    assert_eq!(addrs(&doh_post(h.http, &format!("/{}/apple-tv", m.id), &ads).await.body), [ip("0.0.0.0")]);

    let entries = call(h.http, "GET", &logs, Some(&m.admin), None).await.json();
    assert_eq!(entries["enabled"], true);
    assert_eq!(entries["entries"][0]["device"], "apple-tv");
    assert_eq!(entries["entries"][0]["domain"], "ads.example.com");
    assert_eq!(entries["entries"][0]["action"], "blocked");

    call(h.http, "PATCH", &path, Some(&m.admin), Some(json!({ "log_enabled": false }))).await;
    call(h.http, "PATCH", &path, Some(&m.admin), Some(json!({ "log_enabled": true }))).await;
    assert_eq!(call(h.http, "GET", &logs, Some(&m.admin), None).await.json()["entries"], json!([]));
}

#[tokio::test]
async fn apple_mobileconfig_is_a_plist_for_the_device_path() {
    let h = Harness::start().await;
    let m = h.create("Apple").await;
    let path = format!("/api/profiles/{}/apple.mobileconfig", m.id);
    let options = json!({"device":"Apple TV", "proto":"doh", "exclude_wifi":"Work,Home"});
    let r = call(h.http, "POST", &path, Some(&m.admin), Some(options)).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("application/x-apple-aspen-config"));
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(r.header("content-disposition"), Some(format!("attachment; filename=\"wdns-{}-apple-tv.mobileconfig\"", m.id).as_str()));
    let xml = String::from_utf8(r.body).unwrap();
    assert!(xml.starts_with("<?xml"));
    assert!(xml.contains("com.apple.dnsSettings.managed"));
    assert!(xml.contains("wDNS Everywhere"));
    assert!(xml.contains(&format!("<string>https://d.wdns.app/{}/apple-tv</string>", m.id)));

    assert!(xml.contains("<string>Home</string>"));
    let r_plain = call(h.http, "POST", &path, Some(&m.admin), None).await;
    assert_eq!(r_plain.status, 200);
    assert_eq!(r_plain.header("content-disposition"), Some(format!("attachment; filename=\"wdns-{}.mobileconfig\"", m.id).as_str()));

    let old = format!("{path}?token={}", m.admin);
    assert_eq!(raw(h.http, "GET", &old, &[], &[]).await.status, 405);
    assert_eq!(call(h.http, "POST", &old, None, None).await.status, 401);
    assert_eq!(call(h.http, "POST", &path, Some(&m.admin), Some(json!({"proto":"ftp"}))).await.status, 400);
}

#[tokio::test]
async fn unlinked_addresses_get_no_dns_reply_until_they_link() {
    let h = Harness::start().await;
    let m = h.create("Laptop").await;
    let example = query(21, "example.com", TYPE_A);
    let ads = query(22, "ads.example.com", TYPE_A);

    // Nothing is linked, so UDP and TCP both stay silent.
    assert!(udp_ask(h.dns, &example).await.is_none());
    assert!(tcp_ask(h.dns, &example).await.is_none());

    let linked = call(h.http, "GET", &format!("/api/link/{}", m.link), None, None).await;
    assert_eq!(linked.status, 200);
    assert_eq!(linked.json()["linked"], true);
    assert_eq!(linked.json()["ip"], "127.0.0.1");

    assert_eq!(addrs(&udp_ask(h.dns, &example).await.unwrap()), [ip("93.184.216.34")]);
    assert_eq!(addrs(&udp_ask(h.dns, &ads).await.unwrap()), [ip("0.0.0.0")]);
    assert_eq!(addrs(&tcp_ask(h.dns, &example).await.unwrap()), [ip("93.184.216.34")]);
    assert_eq!(addrs(&tcp_ask(h.dns, &ads).await.unwrap()), [ip("0.0.0.0")]);
}

#[tokio::test]
async fn rotating_the_link_token_retires_the_old_one() {
    let h = Harness::start().await;
    let m = h.create("Refresh").await;
    let rotate = format!("/api/profiles/{}/rotate-link-token", m.id);

    assert_eq!(call(h.http, "POST", &rotate, None, Some(json!({}))).await.status, 401);
    let rotated = call(h.http, "POST", &rotate, Some(&m.admin), Some(json!({}))).await;
    assert_eq!(rotated.status, 200);
    let fresh = text(&rotated.json()["link_token"]);
    assert_ne!(fresh, m.link);
    assert_eq!(rotated.json()["link_url"], format!("https://my.wdns.app/api/link/{fresh}"));

    let old = call(h.http, "GET", &format!("/api/link/{}", m.link), None, None).await;
    assert_eq!(old.status, 404);
    assert_eq!(old.json()["error"], "Unknown link token.");
    assert_eq!(call(h.http, "GET", &format!("/api/link/{fresh}"), None, None).await.status, 200);
}

#[tokio::test]
async fn deleting_a_profile_drops_its_dns_links_and_its_doh_endpoint() {
    let h = Harness::start().await;
    let m = h.create("Gone").await;
    let example = query(31, "example.com", TYPE_A);
    let path = format!("/api/profiles/{}", m.id);

    call(h.http, "GET", &format!("/api/link/{}", m.link), None, None).await;
    assert_eq!(addrs(&udp_ask(h.dns, &example).await.unwrap()), [ip("93.184.216.34")]);

    let deleted = call(h.http, "DELETE", &path, Some(&m.admin), None).await;
    assert_eq!(deleted.status, 200);
    assert_eq!(deleted.json()["deleted"], true);

    assert_eq!(call(h.http, "GET", &path, Some(&m.admin), None).await.status, 401);
    assert_eq!(doh_post(h.http, &format!("/{}", m.id), &example).await.status, 404);
    assert!(udp_ask(h.dns, &example).await.is_none(), "a deleted profile's links stop answering");
}

#[tokio::test]
async fn link_ip_post_ignores_supplied_ip_and_binds_caller_only() {
    let h = Harness::start().await;
    let m = h.create("Attacker").await;
    let r = call(
        h.http,
        "POST",
        &format!("/api/profiles/{}/link-ip", m.id),
        Some(&m.admin),
        Some(json!({ "ip": "203.0.113.99" })),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["ip"], "127.0.0.1");
    assert_eq!(r.json()["linked_ips"], json!(["127.0.0.1"]));
}

#[tokio::test]
async fn custom_lists_filter_per_profile_and_clean_up_on_remove() {
    let fetcher: FetchFn = Arc::new(|url| {
        Box::pin(async move {
            if url == "https://lists.example.org/custom.txt" {
                Ok("||custom-ad.example.net^\n@@||ok.custom-ad.example.net^\n".to_owned())
            } else {
                Err("Server returned HTTP 404.".to_owned())
            }
        })
    });
    let mgr = Arc::new(CustomListManager::with_fetcher(None, fetcher));
    let h = Harness::start_with_custom_lists(mgr.clone()).await;
    let a = h.create("Profile A").await;
    let b = h.create("Profile B").await;

    let patch = call(
        h.http,
        "PATCH",
        &format!("/api/profiles/{}", a.id),
        Some(&a.admin),
        Some(json!({ "custom_lists": [{ "url": "https://lists.example.org/custom.txt" }] })),
    )
    .await;
    assert_eq!(patch.status, 200);
    let body = patch.json();
    let list_id = text(&body["config"]["custom_lists"][0]["id"]);
    assert!(list_id.starts_with("url-"));
    assert_eq!(body["custom_list_statuses"][&list_id]["domains"], 2);

    // Profile A blocks custom-ad.example.net and allows ok.custom-ad.example.net.
    let blocked_q = query(40, "custom-ad.example.net", TYPE_A);
    let allowed_q = query(41, "ok.custom-ad.example.net", TYPE_A);
    let resp_a = doh_post(h.http, &format!("/{}", a.id), &blocked_q).await;
    assert_eq!(resp_a.status, 200);
    assert_eq!(addrs(&resp_a.body), [ip("0.0.0.0")]);

    let resp_a_ok = doh_post(h.http, &format!("/{}", a.id), &allowed_q).await;
    assert_eq!(resp_a_ok.status, 200);
    assert_eq!(addrs(&resp_a_ok.body), [ip("93.184.216.34")]);

    // Explain reports the custom list ID.
    let exp = call(
        h.http,
        "GET",
        &format!("/api/profiles/{}/explain?domain=custom-ad.example.net", a.id),
        Some(&a.admin),
        None,
    )
    .await;
    assert_eq!(exp.status, 200);
    assert_eq!(exp.json()["action"], "blocked");
    assert_eq!(exp.json()["lists"], json!([list_id]));

    // Profile B is unaffected by Profile A's custom list.
    let resp_b = doh_post(h.http, &format!("/{}", b.id), &blocked_q).await;
    assert_eq!(resp_b.status, 200);
    assert_eq!(addrs(&resp_b.body), [ip("93.184.216.34")]);

    // Removing the custom list stops blocking and GCs the cached list.
    let rm = call(
        h.http,
        "PATCH",
        &format!("/api/profiles/{}", a.id),
        Some(&a.admin),
        Some(json!({ "custom_lists": [] })),
    )
    .await;
    assert_eq!(rm.status, 200);
    assert_eq!(mgr.len(), 0);
    let after = doh_post(h.http, &format!("/{}", a.id), &blocked_q).await;
    assert_eq!(addrs(&after.body), [ip("93.184.216.34")]);
}

#[tokio::test]
async fn custom_lists_reject_ssrf_and_invalid_urls() {
    let h = Harness::start().await;
    let m = h.create("Guard").await;
    let path = format!("/api/profiles/{}", m.id);
    for bad in [
        "http://example.org/list.txt",
        "https://127.0.0.1/list.txt",
        "https://169.254.169.254/latest/meta-data/",
        "https://example.org:8443/list.txt",
        "https://user:pass@example.org/list.txt",
    ] {
        let r = call(h.http, "PATCH", &path, Some(&m.admin), Some(json!({ "custom_lists": [{ "url": bad }] }))).await;
        assert_eq!(r.status, 400, "{bad} should be rejected");
    }
    let too_many: Vec<Value> = (0..11).map(|i| json!({ "url": format!("https://example.org/l{i}.txt") })).collect();
    let r = call(h.http, "PATCH", &path, Some(&m.admin), Some(json!({ "custom_lists": too_many }))).await;
    assert_eq!(r.status, 400);
}

#[tokio::test]
async fn concurrent_pause_is_not_clobbered_by_custom_list_patch() {
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let started_ref = started.clone();
    let release_ref = release.clone();
    let fetcher: FetchFn = Arc::new(move |_| {
        let s = started_ref.clone();
        let r = release_ref.clone();
        Box::pin(async move {
            s.notify_one();
            r.notified().await;
            Ok("||slow-list.example.net^\n".to_owned())
        })
    });
    let mgr = Arc::new(CustomListManager::with_fetcher(None, fetcher));
    let h = Harness::start_with_custom_lists(mgr).await;
    let m = h.create("Race").await;

    let http = h.http;
    let id = m.id.clone();
    let admin = m.admin.clone();
    let patch_task = tokio::spawn(async move {
        call(
            http,
            "PATCH",
            &format!("/api/profiles/{id}"),
            Some(&admin),
            Some(json!({ "custom_lists": [{ "url": "https://lists.example.org/slow.txt" }] })),
        )
        .await
    });

    // Wait until PATCH is blocked inside the custom list fetch, then pause the profile.
    timeout(Duration::from_secs(5), started.notified()).await.unwrap();
    let pause_resp = call(
        h.http,
        "POST",
        &format!("/api/profiles/{}/pause", m.id),
        Some(&m.admin),
        Some(json!({ "seconds": 3600 })),
    )
    .await;
    assert_eq!(pause_resp.status, 200);
    let paused_until = pause_resp.json()["paused_until"].as_u64().unwrap();
    assert!(paused_until > 0);

    // Let the PATCH finish and verify it preserved both the pause and the custom list.
    release.notify_one();
    let patch_resp = patch_task.await.unwrap();
    assert_eq!(patch_resp.status, 200);
    let cfg = &patch_resp.json()["config"];
    assert_eq!(cfg["paused_until"].as_u64().unwrap(), paused_until);
    assert_eq!(cfg["custom_lists"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn new_profiles_default_to_recommended_baseline() {
    let h = Harness::start().await;
    let m = h.create("Baseline").await;
    let r = call(h.http, "GET", &format!("/api/profiles/{}", m.id), Some(&m.admin), None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["config"]["selected_lists"], json!(["hagezi-pro", "hagezi-tif"]));
}

#[tokio::test]
async fn per_profile_rate_limit_isolates_profiles() {
    let h = Harness::start().await;
    let a = h.create("Flooded").await;
    let b = h.create("Neighbor").await;
    let check = query(55, "check.wdns.app", TYPE_A);
    let mut got_429 = false;
    // Per-profile burst is 300 while per-IP burst is 400, so 310 queries trip only profile `a`.
    for _ in 0..310 {
        if doh_post(h.http, &format!("/{}", a.id), &check).await.status == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "flooded profile should hit per-profile 429 before per-IP limit");
    assert_eq!(doh_post(h.http, &format!("/{}", b.id), &check).await.status, 200);
}

#[tokio::test]
async fn nonce_connection_check_identifies_matching_and_other_profiles() {
    let h = Harness::start().await;
    let a = h.create("Primary").await;
    let b = h.create("Other").await;
    let nonce = "a1b2c3d4e5f60718";

    // Unseen nonce reports connected: false.
    let unseen = call(h.http, "GET", &format!("/api/profiles/{}/check?nonce={nonce}", a.id), Some(&a.admin), None).await;
    assert_eq!(unseen.status, 200);
    assert_eq!(
        unseen.json(),
        json!({ "connected": false, "same_profile": false, "device": null, "transport": null })
    );

    // Invalid nonce rejected; unauthenticated request rejected.
    let bad = call(h.http, "GET", &format!("/api/profiles/{}/check?nonce=BAD", a.id), Some(&a.admin), None).await;
    assert_eq!(bad.status, 400);
    let unauth = call(h.http, "GET", &format!("/api/profiles/{}/check?nonce={nonce}", a.id), None, None).await;
    assert_eq!(unauth.status, 401);

    // DoH probe query returns NXDOMAIN immediately.
    let probe = query(77, &format!("c-{nonce}.d.wdns.app"), TYPE_A);
    let resp = doh_post(h.http, &format!("/{}/macbook", a.id), &probe).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body[3] & 0x0f, 3);

    // Same profile sees transport + device.
    let same = call(h.http, "GET", &format!("/api/profiles/{}/check?nonce={nonce}", a.id), Some(&a.admin), None).await;
    assert_eq!(same.status, 200);
    assert_eq!(
        same.json(),
        json!({ "connected": true, "same_profile": true, "device": "macbook", "transport": "DoH" })
    );

    // Different profile sees connected: true, same_profile: false, without leaking device or transport.
    let other = call(h.http, "GET", &format!("/api/profiles/{}/check?nonce={nonce}", b.id), Some(&b.admin), None).await;
    assert_eq!(other.status, 200);
    assert_eq!(
        other.json(),
        json!({ "connected": true, "same_profile": false, "device": null, "transport": null })
    );
}

#[tokio::test]
async fn health_ready_and_internal_metrics_behave_correctly() {
    let h = Harness::start().await;

    // Ready returns 200 when index has lists and node is not draining.
    let r = call(h.http, "GET", "/ready", None, None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["ready"], true);
    assert_eq!(r.json()["draining"], false);
    assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(r.header("referrer-policy"), Some("no-referrer"));

    // Metrics succeed on direct loopback and omit PII/IPs.
    let m = call(h.http, "GET", "/metrics", None, None).await;
    assert_eq!(m.status, 200);
    let text = String::from_utf8(m.body).unwrap();
    assert!(text.contains("wdns_ready 1"));
    assert!(text.contains("wdns_queries_total "));
    assert!(text.contains("wdns_cache_hits_total "));
    assert!(text.contains("wdns_index_lists 1"));

    // Metrics are refused when forwarded through a proxy.
    let proxied = raw(h.http, "GET", "/metrics", &[("X-Forwarded-For", "203.0.113.5")], &[]).await;
    assert_eq!(proxied.status, 403);
    let proxied_real = raw(h.http, "GET", "/metrics", &[("X-Real-IP", "203.0.113.5")], &[]).await;
    assert_eq!(proxied_real.status, 403);

    // Draining flips /ready to 503 while /health stays 200.
    h.state.draining.store(true, Ordering::Release);
    let draining = call(h.http, "GET", "/ready", None, None).await;
    assert_eq!(draining.status, 503);
    assert_eq!(draining.json()["ready"], false);
    assert_eq!(draining.json()["draining"], true);
    assert_eq!(call(h.http, "GET", "/health", None, None).await.status, 200);

    // Empty index also returns 503 from /ready.
    h.state.draining.store(false, Ordering::Release);
    h.state.engine.swap_index(MultiIndex::empty());
    let empty = call(h.http, "GET", "/ready", None, None).await;
    assert_eq!(empty.status, 503);
    assert_eq!(empty.json()["ready"], false);
    assert_eq!(empty.json()["lists"], 0);
}

#[tokio::test]
async fn input_bounds_name_length_dedup_lists_and_oversized_doh_get() {
    let h = Harness::start().await;
    let long_name = "a".repeat(129);
    let r = call(h.http, "POST", "/api/profiles", None, Some(json!({ "name": long_name }))).await;
    assert_eq!(r.status, 400);

    let m = h.create("Bounded").await;
    let patch_long = call(
        h.http,
        "PATCH",
        &format!("/api/profiles/{}", m.id),
        Some(&m.admin),
        Some(json!({ "name": long_name })),
    )
    .await;
    assert_eq!(patch_long.status, 400);

    let dedup = call(
        h.http,
        "PATCH",
        &format!("/api/profiles/{}", m.id),
        Some(&m.admin),
        Some(json!({ "selected_lists": ["hagezi-pro", "hagezi-pro", "hagezi-tif", "hagezi-pro"] })),
    )
    .await;
    assert_eq!(dedup.status, 200);
    assert_eq!(dedup.json()["config"]["selected_lists"], json!(["hagezi-pro", "hagezi-tif"]));

    let huge_b64 = "A".repeat(6000);
    let huge_get = raw(h.http, "GET", &format!("/{}?dns={huge_b64}", m.id), &[], &[]).await;
    assert_eq!(huge_get.status, 400);
}

#[tokio::test]
async fn link_token_endpoint_is_rate_limited() {
    let h = Harness::start().await;
    let mut got_429 = false;
    for _ in 0..25 {
        if call(h.http, "GET", "/api/link/not-a-real-token", None, None).await.status == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "repeated /api/link calls should hit 429");
}

#[tokio::test]
async fn link_csrf_and_cross_profile_conflict_are_rejected() {
    let h = Harness::start().await;
    let a = h.create("Owner").await;
    let b = h.create("Other").await;

    // Cross-site navigation / <img> CSRF is blocked with 403.
    let csrf = raw(
        h.http,
        "GET",
        &format!("/api/link/{}", a.link),
        &[("Sec-Fetch-Site", "cross-site")],
        &[],
    )
    .await;
    assert_eq!(csrf.status, 403);

    // Same-origin (or none, or no header) succeeds.
    let ok = raw(
        h.http,
        "GET",
        &format!("/api/link/{}", a.link),
        &[("Sec-Fetch-Site", "same-origin")],
        &[],
    )
    .await;
    assert_eq!(ok.status, 200);

    // Another profile cannot silently steal the already-linked IP (409 Conflict).
    let steal = call(h.http, "GET", &format!("/api/link/{}", b.link), None, None).await;
    assert_eq!(steal.status, 409);

    // Re-linking the same profile still succeeds.
    let relink = raw(
        h.http,
        "GET",
        &format!("/api/link/{}", a.link),
        &[("Sec-Fetch-Site", "none")],
        &[],
    )
    .await;
    assert_eq!(relink.status, 200);
}

#[tokio::test]
async fn unknown_profile_doh_probes_are_rate_limited() {
    let h = Harness::start().await;
    let ads = query(1, "ads.example.com", TYPE_A);
    let mut got_429 = false;
    for _ in 0..15 {
        if doh_post(h.http, "/zzzzzz", &ads).await.status == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "repeated 404 DoH probes should hit 429");
}

#[tokio::test]
async fn invites_gate_creation_only_and_accept_either_credential() {
    let h = Harness::configured(Arc::new(CustomListManager::in_memory()), |cfg| {
        cfg.invite_code = Some(Secret::new("correct-code"));
    }).await;
    let info = call(h.http, "GET", "/api/info", None, None).await.json();
    assert_eq!(info["invite_required"], true);
    assert!(!info.to_string().contains("correct-code"));
    let path = "/api/profiles";
    for body in [None, Some(json!({"invite_code":"wrong"}))] {
        let r = call(h.http, "POST", path, None, body).await;
        assert_eq!(r.status, 403);
        assert!(text(&r.json()["error"]).contains("invite code"));
    }
    assert_eq!(h.state.store.profile_count_fast(), 0);
    let r = call(h.http, "POST", path, None, Some(json!({"invite_code":"correct-code"}))).await;
    assert_eq!(r.status, 201);
    let profile = format!("{path}/{}", text(&r.json()["id"]));
    assert_eq!(call(h.http, "GET", &profile, Some(&text(&r.json()["admin_token"])), None).await.status, 200);
    assert_eq!(raw(h.http, "POST", path, &[("X-Invite-Code", "correct-code")], &[]).await.status, 201);
}

#[tokio::test]
async fn only_operator_can_suspend_and_restore_all_profile_access() {
    let h = Harness::configured(Arc::new(CustomListManager::in_memory()), |cfg| {
        cfg.admin_token = Some(Secret::new("operator"));
    }).await;
    let m = h.create("Home").await;
    let profile = format!("/api/profiles/{}", m.id);
    let admin = format!("/api/admin/profiles/{}/suspend", m.id);
    let link = format!("/api/link/{}", m.link);
    let doh = format!("/{}", m.id);
    let q = query(37, "example.com", TYPE_A);
    assert_eq!(call(h.http, "POST", &link, None, None).await.status, 200);
    assert_eq!(doh_post(h.http, &doh, &q).await.body[3] & 15, 0);
    let body = || Some(json!({"suspended":true}));
    for token in [None, Some(m.admin.as_str())] {
        assert_eq!(call(h.http, "POST", &admin, token, body()).await.status, 401);
    }
    let r = call(h.http, "PATCH", &profile, Some(&m.admin), body()).await;
    assert_eq!(r.json()["config"]["suspended"], false);
    assert_eq!(call(h.http, "POST", &admin, Some("operator"), body()).await.status, 200);
    h.state.store.reload_from_db().unwrap();
    for method in ["GET", "PATCH", "DELETE"] {
        assert_eq!(call(h.http, method, &profile, Some(&m.admin), None).await.status, 403);
    }
    assert_eq!(call(h.http, "GET", &link, None, None).await.status, 403);
    assert_eq!(call(h.http, "POST", &format!("{profile}/apple.mobileconfig"), Some(&m.admin), None).await.status, 403);
    for wire in [doh_post(h.http, &doh, &q).await.body, udp_ask(h.dns, &q).await.unwrap(), tcp_ask(h.dns, &q).await.unwrap()] {
        assert_eq!(&wire[..2], &q[..2]);
        assert_eq!(wire[3] & 15, 5);
    }
    let restore = Some(json!({"suspended":false}));
    assert_eq!(call(h.http, "POST", &admin, Some("operator"), restore).await.status, 200);
    assert_eq!(call(h.http, "GET", &profile, Some(&m.admin), None).await.status, 200);
    assert_eq!(doh_post(h.http, &doh, &q).await.body[3] & 15, 0);
}

#[tokio::test]
async fn denied_networks_cannot_reach_the_portal_or_query_even_a_linked_address() {
    let h = Harness::configured(Arc::new(CustomListManager::in_memory()), |cfg| {
        cfg.blocked_cidrs = BlockedNetworks::parse("127.0.0.0/8").unwrap();
    }).await;
    let m = h.state.store.create_profile("test").unwrap();
    h.state.store.link_ip(&m.id, ip("127.0.0.1")).unwrap();
    let q = query(42, "example.com", TYPE_A);
    let spoof = [("X-Real-IP", "192.0.2.1")];
    assert_eq!(raw(h.http, "GET", "/", &spoof, &[]).await.status, 403);
    assert_eq!(doh_post(h.http, &format!("/{}", m.id), &q).await.status, 403);
    assert!(udp_ask(h.dns, &q).await.is_none());
    assert!(tcp_ask(h.dns, &q).await.is_none());

    let h = Harness::configured(Arc::new(CustomListManager::in_memory()), |cfg| {
        cfg.trust_proxy = true;
        cfg.blocked_cidrs = BlockedNetworks::parse("192.0.2.0/24").unwrap();
    }).await;
    assert_eq!(raw(h.http, "GET", "/api/info", &spoof, &[]).await.status, 403);
    assert_eq!(raw(h.http, "GET", "/api/info", &[], &[]).await.status, 200);
}

#[tokio::test]
async fn profile_stats_flush_persist_and_reset_via_api() {
    let h = Harness::start().await;
    let m = h.create("Stats").await;
    let doh = format!("/{}", m.id);
    assert_eq!(doh_post(h.http, &doh, &query(1, "ads.example.com", TYPE_A)).await.status, 200);
    assert_eq!(doh_post(h.http, &doh, &query(2, "example.com", TYPE_A)).await.status, 200);

    // Flush pending deltas to SQLite and verify persisted counts match live counts.
    h.state.engine.flush_stats().unwrap();
    assert_eq!(h.state.store.all_stats().unwrap().get(&m.id), Some(&(2, 1)));
    // Second flush is a no-op (no double-counting).
    h.state.engine.flush_stats().unwrap();
    assert_eq!(h.state.store.all_stats().unwrap().get(&m.id), Some(&(2, 1)));

    // Unauthenticated reset is rejected.
    let reset_path = format!("/api/profiles/{}/stats/reset", m.id);
    assert_eq!(call(h.http, "POST", &reset_path, None, None).await.status, 401);

    // Authenticated reset clears both live and persisted totals and records stats.since.
    let reset = call(h.http, "POST", &reset_path, Some(&m.admin), None).await;
    assert_eq!(reset.status, 200);
    let since = reset.json()["since"].as_u64().unwrap();
    assert!(since > 0);
    let profile = call(h.http, "GET", &format!("/api/profiles/{}", m.id), Some(&m.admin), None).await.json();
    assert_eq!(profile["stats"]["queries"], 0);
    assert_eq!(profile["stats"]["blocked"], 0);
    assert_eq!(profile["stats"]["since"].as_u64(), Some(since));
    assert!(h.state.store.all_stats().unwrap().get(&m.id).is_none());
}
