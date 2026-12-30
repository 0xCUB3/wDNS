//! A primary and a replica as two wdns-hosted processes on this machine, as
//! autoscale.py runs them on two servers: the replica answers DNS with the
//! primary's profiles, linked addresses, index and custom lists, and the
//! portal shows what the replica saw.
#![cfg(unix)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use wdns_core::dns::{self, answers, query, TYPE_A};
use wdns_core::multi::MultiIndex;
use wdns_hosted::custom_lists::custom_list_id;
use wdns_hosted::store::{now_secs, CustomList, Store};

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const LIST_URL: &str = "https://lists.example.com/mine.txt";

/// A port no one uses now. Another process could take it before ours does; the start would then fail loudly.
fn free_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

struct Node {
    child: Child,
    http: SocketAddr,
    dns: SocketAddr,
    cluster: SocketAddr,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Node {
    fn start(dir: &Path, ports: [SocketAddr; 3], primary: Option<SocketAddr>, upstream: SocketAddr) -> Self {
        let [http, dns, cluster] = ports;
        let secret = dir.join("secret");
        std::fs::write(&secret, SECRET).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_wdns-hosted"));
        command
            .env_clear()
            .env("WDNS_DATA_DIR", dir)
            .env("WDNS_HTTP_ADDR", http.to_string())
            .env("WDNS_DNS_ADDR", dns.to_string())
            .env("WDNS_CLUSTER_ADDR", cluster.to_string())
            .env("WDNS_CLUSTER_SECRET_FILE", &secret)
            .env("WDNS_UPSTREAM_TEST_ADDR", upstream.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        if let Some(primary) = primary {
            command.env("WDNS_PRIMARY", primary.to_string()).env("WDNS_NODE_ADDR", cluster.to_string());
        } else {
            // Replicas learn the TTL during their first sync.
            command.env("WDNS_LINKED_IP_TTL_SECS", "16").env("WDNS_ADMIN_TOKEN", "operator");
        }
        let node = Self { child: command.spawn().unwrap(), http, dns, cluster };
        wait("the listener", || TcpStream::connect(http).is_ok());
        node
    }

    fn signal(&self, name: &str) {
        assert!(Command::new("kill").args([name, &self.child.id().to_string()]).status().unwrap().success());
    }

    /// True when the answer for `name` over DoH is a block (0.0.0.0 or a refusal), false when it resolved.
    fn blocks(&self, profile: &str, name: &str) -> Option<bool> {
        let wire = URL_SAFE_NO_PAD.encode(query(1, name, TYPE_A));
        let (status, body) = call(self.http, "GET", &format!("/{profile}/laptop?dns={wire}"), "", None);
        (status == 200).then(|| {
            let ips = answers(&body).unwrap().addresses;
            !ips.iter().any(|ip| ip.to_string() == "93.184.216.34")
        })
    }

    fn udp(&self, name: &str) -> Option<Vec<u8>> {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
        socket.send_to(&query(1, name, TYPE_A), self.dns).unwrap();
        let mut buf = [0u8; 4096];
        socket.recv(&mut buf).ok().map(|n| buf[..n].to_vec())
    }
}

fn call(addr: SocketAddr, method: &str, target: &str, bearer: &str, body: Option<Value>) -> (u16, Vec<u8>) {
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        stream,
        "{method} {target} HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer {bearer}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).unwrap();
    let split = reply.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let status = std::str::from_utf8(&reply[9..12]).unwrap().parse().unwrap();
    (status, reply[split + 4..].to_vec())
}

fn api(node: &Node, method: &str, target: &str, admin: &str, body: Option<Value>) -> Value {
    let (status, body) = call(node.http, method, target, admin, body);
    assert!((200..300).contains(&status), "{method} {target}: {status} {}", String::from_utf8_lossy(&body));
    serde_json::from_slice(&body).unwrap()
}

/// Polls until `check` holds; a replica follows within seconds.
fn wait(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Answers every name with 93.184.216.34.
fn upstream() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = socket.recv_from(&mut buf) {
            let mut out = buf[..dns::question(&buf[..n]).map(|_| n).unwrap_or(n)].to_vec();
            out[2] |= 0x80;
            out[6..8].copy_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 93, 184, 216, 34]);
            let _ = socket.send_to(&out, peer);
        }
    });
    addr
}

fn write_index(dir: &Path, generation: u64, domains: &str) {
    let index = MultiIndex::from_lists(generation, 0, &[("hagezi-pro", domains)]).unwrap();
    std::fs::write(dir.join("next"), index.as_bytes()).unwrap();
    std::fs::rename(dir.join("next"), dir.join("multi.bin")).unwrap();
}

#[test]
fn a_replica_process_serves_the_primarys_profiles_and_reports_back() {
    let upstream = upstream();
    let (p_dir, r_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (p_ports, r_ports) = ([free_port(), free_port(), free_port()], [free_port(), free_port(), free_port()]);
    write_index(p_dir.path(), 1, "ads.example.com\n");
    let primary = Node::start(p_dir.path(), p_ports, None, upstream);
    let replica = Node::start(r_dir.path(), r_ports, Some(primary.cluster), upstream);
    let ready = |n: &Node| call(n.cluster, "GET", "/ready", "", None).0 == 200;
    wait("the first sync", || ready(&replica));

    // A profile made on the portal answers on the replica, with the primary's index.
    let made = api(&primary, "POST", "/api/profiles", "", Some(json!({ "name": "home" })));
    let (id, admin) = (made["id"].as_str().unwrap(), made["admin_token"].as_str().unwrap());
    let path = |rest: &str| format!("/api/profiles/{id}{rest}");
    wait("the profile", || replica.blocks(id, "ads.example.com") == Some(true));
    assert_eq!(replica.blocks(id, "fine.example.com"), Some(false));

    // So do edits and pauses.
    api(&primary, "PATCH", &path(""), admin, Some(json!({ "blocked": ["fine.example.com"], "log_enabled": true })));
    wait("the edit", || replica.blocks(id, "fine.example.com") == Some(true));

    // The replica has no portal, and its cluster port wants the secret.
    assert_eq!(call(replica.http, "GET", &path(""), admin, None).0, 404);
    assert_ne!(call(replica.http, "GET", "/api/info", "", None).0, 200);
    assert_ne!(call(replica.http, "POST", "/api/profiles", "", Some(json!({}))).0, 201);
    for node in [&primary, &replica] {
        assert_eq!(call(node.cluster, "GET", "/cluster/state", "", None).0, 401);
        assert_eq!(call(node.cluster, "GET", "/cluster/index", "wrong", None).0, 401);
        assert_ne!(call(node.http, "GET", "/cluster/state", SECRET, None).0, 200, "never on the public listener");
    }

    // Plain DNS answers an address linked at the primary, and stops when it's unlinked.
    assert!(replica.udp("fine.example.com").is_none());
    api(&primary, "POST", &path("/link-ip"), admin, None);
    wait("the link", || replica.udp("other.example.com").is_some());
    // The primary persists activity even if the address only uses the replica.
    let db = rusqlite::Connection::open(p_dir.path().join("profiles.db")).unwrap();
    wait("replica DNS activity", || {
        db.query_row("SELECT last_seen > updated_at FROM linked_ips", [], |r| r.get::<_, bool>(0)).unwrap()
    });
    drop(db);
    let operator_path = format!("/api/admin/profiles/{id}/suspend");
    api(&primary, "POST", &operator_path, "operator", Some(json!({"suspended":true})));
    wait("suspension", || replica.udp("other.example.com").is_some_and(|r| r[3] & 15 == 5));
    api(&primary, "POST", &operator_path, "operator", Some(json!({"suspended":false})));
    wait("reactivation", || replica.udp("other.example.com").is_some_and(|r| r[3] & 15 == 0));
    api(&primary, "DELETE", &path("/link-ip"), admin, None);
    wait("the unlink", || replica.udp("other.example.com").is_none());

    // The connection check finds a probe the replica answered.
    let nonce = "0123456789abcdef";
    assert_eq!(api(&primary, "GET", &path(&format!("/check?nonce={nonce}")), admin, None)["connected"], false);
    replica.blocks(id, &format!("c-{nonce}.d.wdns.app"));
    let check = api(&primary, "GET", &path(&format!("/check?nonce={nonce}")), admin, None);
    assert_eq!(check, json!({ "connected": true, "same_profile": true, "device": "laptop", "transport": "DoH" }));

    // Counters and logs add up over both nodes.
    let queries = |primary: &Node| api(primary, "GET", &path(""), admin, None)["stats"]["queries"].as_u64().unwrap();
    let logged = |primary: &Node, name: &str| {
        let logs = api(primary, "GET", &path("/logs"), admin, None);
        logs["entries"].as_array().unwrap().iter().filter(|e| e["domain"] == name).count()
    };
    let before = queries(&primary);
    replica.blocks(id, "on-replica.example.com");
    primary.blocks(id, "on-primary.example.com");
    assert_eq!(queries(&primary), before + 2);
    assert_eq!((logged(&primary, "on-replica.example.com"), logged(&primary, "on-primary.example.com")), (1, 1));
    api(&primary, "DELETE", &path("/logs"), admin, None);
    assert_eq!((logged(&primary, "on-replica.example.com"), logged(&primary, "on-primary.example.com")), (0, 0));

    // The nightly index reaches the replica after the primary loads it.
    write_index(p_dir.path(), 2, "new.example.com\n");
    primary.signal("-HUP");
    wait("the new index", || replica.blocks(id, "new.example.com") == Some(true));
    assert_eq!(replica.blocks(id, "ads.example.com"), Some(false));
    // SIGHUP on a replica (a new certificate) leaves its profiles alone.
    replica.signal("-HUP");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(replica.blocks(id, "new.example.com"), Some(true));

    // The primary goes away: the replica keeps answering.
    primary.signal("-TERM");
    drop(primary);
    assert_eq!(replica.blocks(id, "new.example.com"), Some(true));

    // It comes back with a compiled custom list, and the replica takes everything again.
    let list = custom_list_id(LIST_URL);
    let lists = p_dir.path().join("custom-lists");
    std::fs::create_dir_all(&lists).unwrap();
    let compiled = MultiIndex::from_lists(1, 0, &[(list.as_str(), "mine.example.com\n")]).unwrap();
    std::fs::write(lists.join(format!("{list}.wdnm")), compiled.as_bytes()).unwrap();
    let status = json!({ "id": list, "url": LIST_URL, "domains": 1, "updated_at": now_secs(), "error": null });
    std::fs::write(lists.join(format!("{list}.json")), status.to_string()).unwrap();
    {
        let store = Store::open(p_dir.path().join("profiles.db")).unwrap();
        let mut config = (*store.get_config(id).unwrap()).clone();
        config.custom_lists = vec![CustomList { id: list.clone(), url: LIST_URL.into() }];
        store.update_config(id, config).unwrap();
    }
    let primary = Node::start(p_dir.path(), p_ports, None, upstream);
    wait("the custom list", || replica.blocks(id, "mine.example.com") == Some(true));
    assert!(r_dir.path().join("custom-lists").join(format!("{list}.wdnm")).exists());

    // A replica that stops hands its counters and log over.
    wait("the replica to report", || logged(&primary, "mine.example.com") > 0);
    let (count, entries) = (queries(&primary), logged(&primary, "mine.example.com"));
    replica.signal("-TERM");
    let mut replica = replica;
    assert!(replica.child.wait().unwrap().success());
    assert_eq!((queries(&primary), logged(&primary, "mine.example.com")), (count, entries));
    assert!(!r_dir.path().join("profiles.db").exists(), "a replica keeps no profiles on disk");
}
