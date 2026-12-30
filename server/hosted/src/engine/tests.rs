//! DNS fixtures, rule precedence, rewrites and answer review.

mod activity;
mod coalescing;

use super::*;
use crate::store::{ProfileConfig, RewriteRule};
use std::net::SocketAddr;
use tokio::sync::Notify;
use wdns_core::dns::{self, answers, query, TYPE_A, TYPE_AAAA, TYPE_CNAME};
use wdns_core::filter::{SELF_TEST_ADDRESS, SELF_TEST_NAME};

/// Answers `q` with `records` (type, TTL, rdata), keeping its ID and question.
fn respond(q: &[u8], records: &[(u16, u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = q.to_vec();
    out[2] |= 0x80;
    out[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
    for (rtype, ttl, rdata) in records {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    out
}

fn plain(q: &[u8]) -> Vec<u8> {
    respond(q, &[(TYPE_A, 300, vec![1, 2, 3, 4])])
}

fn name_wire(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// A UDP upstream that answers every query with `reply`.
async fn spawn_upstream(reply: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&reply(&buf[..n]), peer).await;
        }
    });
    addr
}

async fn engine(
    store: Arc<Store>,
    lists: &[(&str, &str)],
    reply: impl Fn(&[u8]) -> Vec<u8> + Send + 'static,
) -> Engine {
    let upstream = UpstreamClient::new(Some(spawn_upstream(reply).await));
    Engine::new(
        store,
        MultiIndex::from_lists(1, 0, lists).unwrap(),
        Arc::new(DnsCache::new(1000)),
        Arc::new(upstream),
        vec!["mesu.apple.com".into()],
        "d.wdns.app".into(),
    )
}

fn store() -> Arc<Store> {
    Arc::new(Store::open_in_memory().unwrap())
}

fn profile(store: &Store, config: ProfileConfig) -> String {
    let created = store.create_profile("test").unwrap();
    store.update_config(&created.id, config).unwrap();
    created.id
}

fn with_lists(lists: &[&str]) -> ProfileConfig {
    ProfileConfig { selected_lists: lists.iter().map(|l| (*l).to_owned()).collect(), ..Default::default() }
}

async fn ask(e: &Engine, profile: &str, name: &str, qtype: u16) -> Vec<u8> {
    match e.handle_query(profile, None, &query(1, name, qtype)).await {
        QueryOutcome::Response(r) => r,
        QueryOutcome::UnknownProfile => panic!("{profile} is not a profile"),
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn addresses(resp: &[u8]) -> Vec<IpAddr> {
    answers(resp).unwrap().addresses
}

fn is_blocked(resp: &[u8]) -> bool {
    addresses(resp) == [ip("0.0.0.0")]
}

fn rcode(resp: &[u8]) -> u8 {
    resp[3] & 0x0f
}

fn answer_ttl(resp: &[u8], name: &str) -> u32 {
    let at = query(1, name, TYPE_A).len() + 6;
    u32::from_be_bytes(resp[at..at + 4].try_into().unwrap())
}

#[tokio::test]
async fn upstream_sees_padding_instead_of_subnets_and_malformed_options_never_leave() {
    let store = store();
    let id = profile(&store, ProfileConfig::default());
    let mut q = query(9, "private.example", TYPE_A);
    q[11] = 1;
    q.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 27]);
    let offset = q.len();
    q.extend_from_slice(&[0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2]);
    q.extend_from_slice(&[0, 15, 0, 2, 0, 3]);
    q.extend_from_slice(&[0, 8, 0, 6, 0, 2, 16, 0, 0x20, 1]);
    let mut expected = q[..offset].to_vec();
    expected.extend_from_slice(&[0, 12, 0, 7, 0, 0, 0, 0, 0, 0, 0]);
    expected.extend_from_slice(&[0, 15, 0, 2, 0, 3]);
    expected.extend_from_slice(&[0, 12, 0, 6, 0, 0, 0, 0, 0, 0]);
    let calls = Arc::new(AtomicU64::new(0));
    let count = calls.clone();
    let e = engine(store, &[], move |wire| {
        count.fetch_add(1, Relaxed);
        assert_eq!(wire, expected);
        dns::address_response(wire, 30, Some([1, 2, 3, 4]), None).unwrap()
    })
    .await;
    let QueryOutcome::Response(answer) = e.handle_query(&id, None, &q).await else { panic!() };
    assert_eq!(addresses(&answer), [ip("1.2.3.4")]);
    q[offset + 3] = 255;
    let QueryOutcome::Response(answer) = e.handle_query(&id, None, &q).await else { panic!() };
    assert_eq!(rcode(&answer), 2);
    assert_eq!(calls.load(Relaxed), 1);
}

#[tokio::test]
async fn unknown_profile_is_reported() {
    let e = engine(store(), &[], plain).await;
    assert_eq!(e.handle_query("nope00", None, &query(1, "a.example", TYPE_A)).await, QueryOutcome::UnknownProfile);
}

#[tokio::test]
async fn each_profile_sees_only_its_own_lists() {
    let store = store();
    let a = profile(&store, with_lists(&["one"]));
    let b = profile(&store, with_lists(&["two"]));
    let e = engine(store, &[("one", "blocked.example\n"), ("two", "other.example\n")], plain).await;
    assert!(is_blocked(&ask(&e, &a, "blocked.example", TYPE_A).await));
    assert_eq!(addresses(&ask(&e, &b, "blocked.example", TYPE_A).await), [ip("1.2.3.4")]);
}

#[tokio::test]
async fn user_allow_overrides_a_list_block_and_caps_ttl() {
    let store = store();
    let mut cfg = with_lists(&["one"]);
    cfg.allowed = vec!["blocked.example".into()];
    let p = profile(&store, cfg);
    let e = engine(store, &[("one", "blocked.example\n")], plain).await;
    let r = ask(&e, &p, "blocked.example", TYPE_A).await;
    assert_eq!(addresses(&r), [ip("1.2.3.4")]);
    assert!(answer_ttl(&r, "blocked.example") <= 60);
}

#[tokio::test]
async fn pausing_unblocks_and_caps_ttl() {
    let store = store();
    let active = profile(&store, with_lists(&["one"]));
    let mut cfg = with_lists(&["one"]);
    cfg.paused_until = unix_secs() + 3600;
    let paused = profile(&store, cfg);
    let e = engine(store, &[("one", "blocked.example\n")], plain).await;
    assert!(is_blocked(&ask(&e, &active, "blocked.example", TYPE_A).await));
    let r = ask(&e, &paused, "blocked.example", TYPE_A).await;
    assert_eq!(addresses(&r), [ip("1.2.3.4")]);
    assert!(answer_ttl(&r, "blocked.example") <= 60);
}

#[tokio::test]
async fn self_test_answers_while_protected_and_passes_when_paused() {
    let store = store();
    let on = profile(&store, with_lists(&["ads"]));
    let mut cfg = with_lists(&["ads"]);
    cfg.paused_until = unix_secs() + 3600;
    let paused = profile(&store, cfg);
    let e = engine(store, &[("ads", "check.wdns.app\n")], plain).await;
    assert_eq!(addresses(&ask(&e, &on, SELF_TEST_NAME, TYPE_A).await), [IpAddr::from(SELF_TEST_ADDRESS)]);
    assert_eq!(addresses(&ask(&e, &paused, SELF_TEST_NAME, TYPE_A).await), [ip("1.2.3.4")]);
}

#[tokio::test]
async fn rewrites_answer_with_their_configured_addresses() {
    let store = store();
    let mut cfg = with_lists(&[]);
    cfg.rewrites = vec![
        RewriteRule { name: "nas.home".into(), address: "192.168.1.5".into() },
        RewriteRule { name: "nas.home".into(), address: "fd00::5".into() },
    ];
    let p = profile(&store, cfg);
    let e = engine(store, &[], plain).await;
    assert_eq!(addresses(&ask(&e, &p, "nas.home", TYPE_A).await), [ip("192.168.1.5")]);
    assert_eq!(addresses(&ask(&e, &p, "nas.home", TYPE_AAAA).await), [ip("fd00::5")]);
}

#[tokio::test]
async fn bypass_names_are_refused_or_blocked_unless_allowed() {
    let store = store();
    let p = profile(&store, with_lists(&[]));
    let mut allow_cfg = with_lists(&[]);
    allow_cfg.allowed = vec!["dns.google".into()];
    let allowed = profile(&store, allow_cfg);
    let mut strict_cfg = with_lists(&[]);
    strict_cfg.keep_apple_relay = false;
    let strict = profile(&store, strict_cfg);
    let e = engine(store, &[], plain).await;
    assert_eq!(rcode(&ask(&e, &p, "use-application-dns.net", TYPE_A).await), 3);
    // Default keeps Apple's relay reachable so wDNS Everywhere doesn't break the iOS app.
    assert_eq!(addresses(&ask(&e, &p, "mask.icloud.com", TYPE_A).await), [ip("1.2.3.4")]);
    assert!(is_blocked(&ask(&e, &p, "dns.google", TYPE_A).await));
    assert_eq!(addresses(&ask(&e, &allowed, "dns.google", TYPE_A).await), [ip("1.2.3.4")]);
    // Turning keep_apple_relay off blocks Private Relay network-wide.
    assert_eq!(rcode(&ask(&e, &strict, "mask.icloud.com", TYPE_A).await), 3);
}

#[tokio::test]
async fn keep_apple_relay_bypasses_blocklists_and_cname_uncloaking() {
    let store = store();
    let p = profile(&store, with_lists(&["hagezi-doh-bypass"]));
    let mut strict_cfg = with_lists(&["hagezi-doh-bypass"]);
    strict_cfg.keep_apple_relay = false;
    let strict = profile(&store, strict_cfg);
    let reply = |q: &[u8]| {
        respond(q, &[(TYPE_CNAME, 60, name_wire("mask.apple-dns.net")), (TYPE_A, 60, vec![172, 224, 75, 9])])
    };
    let e = engine(store, &[("hagezi-doh-bypass", "mask.icloud.com\nmask-h2.icloud.com\nmask.apple-dns.net\n")], reply)
        .await;
    // Default keep_apple_relay keeps Apple's relay reachable even with hagezi-doh-bypass on.
    assert_eq!(addresses(&ask(&e, &p, "mask.icloud.com", TYPE_A).await), [ip("172.224.75.9")]);
    assert_eq!(addresses(&ask(&e, &p, "mask-h2.icloud.com", TYPE_A).await), [ip("172.224.75.9")]);
    // Turning keep_apple_relay off still blocks Private Relay.
    assert_eq!(rcode(&ask(&e, &strict, "mask.icloud.com", TYPE_A).await), 3);
}

#[tokio::test]
async fn cname_cloaking_blocks_a_first_party_name() {
    let store = store();
    let p = profile(&store, with_lists(&["trackers"]));
    let mut off_cfg = with_lists(&["trackers"]);
    off_cfg.uncloak_cnames = false;
    let off = profile(&store, off_cfg);
    let reply =
        |q: &[u8]| respond(q, &[(TYPE_CNAME, 60, name_wire("shop.tracker.net")), (TYPE_A, 60, vec![93, 184, 216, 34])]);
    let e = engine(store, &[("trackers", "tracker.net\n")], reply).await;
    assert!(is_blocked(&ask(&e, &p, "metrics.shop.example", TYPE_A).await));
    assert_eq!(addresses(&ask(&e, &off, "metrics.shop.example", TYPE_A).await), [ip("93.184.216.34")]);
}

#[tokio::test]
async fn rebinding_blocks_public_names_but_not_local_ones() {
    let store = store();
    let on = profile(&store, with_lists(&[]));
    let mut off_cfg = with_lists(&[]);
    off_cfg.block_rebinding = false;
    let off = profile(&store, off_cfg);
    let reply = |q: &[u8]| respond(q, &[(TYPE_A, 300, vec![192, 168, 1, 1])]);
    let e = engine(store, &[], reply).await;
    assert!(is_blocked(&ask(&e, &on, "evil.example.com", TYPE_A).await));
    assert_eq!(addresses(&ask(&e, &on, "nas.local", TYPE_A).await), [ip("192.168.1.1")]);
    assert_eq!(addresses(&ask(&e, &on, "192-168-1-5.abc.plex.direct", TYPE_A).await), [ip("192.168.1.1")]);
    assert_eq!(addresses(&ask(&e, &off, "evil.example.com", TYPE_A).await), [ip("192.168.1.1")]);
}

#[tokio::test]
async fn apple_exception_passes_unless_turned_off_or_blocked_by_the_user() {
    let store = store();
    let p = profile(&store, with_lists(&["ads"]));
    let mut off_cfg = with_lists(&["ads"]);
    off_cfg.exceptions_enabled = false;
    let off = profile(&store, off_cfg);
    let mut user_cfg = with_lists(&["ads"]);
    user_cfg.blocked = vec!["mesu.apple.com".into()];
    let user = profile(&store, user_cfg);
    let e = engine(store, &[("ads", "mesu.apple.com\n")], plain).await;
    assert_eq!(addresses(&ask(&e, &p, "mesu.apple.com", TYPE_A).await), [ip("1.2.3.4")]);
    assert!(is_blocked(&ask(&e, &off, "mesu.apple.com", TYPE_A).await));
    assert!(is_blocked(&ask(&e, &user, "mesu.apple.com", TYPE_A).await));
}

#[tokio::test]
async fn explain_reports_verdict_reason_and_list_ids() {
    let store = store();
    let p = profile(&store, with_lists(&["ads"]));
    let mut allow_cfg = with_lists(&["ads"]);
    allow_cfg.allowed = vec!["ads.example.com".into()];
    let allowed = profile(&store, allow_cfg);
    let mut paused_cfg = with_lists(&["ads"]);
    paused_cfg.paused_until = unix_secs() + 3600;
    let paused = profile(&store, paused_cfg);
    let e = engine(store, &[("ads", "ads.example.com\n")], plain).await;

    let blocked = e.explain(&p, "ADS.Example.COM.").unwrap();
    assert_eq!(
        (blocked.domain.as_str(), blocked.action.as_str(), blocked.reason.as_str()),
        ("ads.example.com", "blocked", "list")
    );
    assert_eq!(blocked.lists, ["ads"]);
    let passed = e.explain(&p, "news.example").unwrap();
    assert_eq!((passed.action.as_str(), passed.reason.as_str()), ("allowed", "default"));
    assert!(passed.lists.is_empty());
    assert_eq!(e.explain(&allowed, "ads.example.com").unwrap().reason, "user-allow");
    assert_eq!(e.explain(&paused, "ads.example.com").unwrap().reason, "paused");
    assert!(e.explain(&p, "1.2.3.4").is_err());
    assert!(e.explain("nope00", "news.example").is_err());
}

#[tokio::test]
async fn swap_index_changes_matching_live() {
    let store = store();
    let p = profile(&store, with_lists(&["ads"]));
    let e = engine(store, &[("ads", "x.test\n")], plain).await;
    assert!(is_blocked(&ask(&e, &p, "x.test", TYPE_A).await));
    assert_eq!((e.index_generation(), e.index_list_count()), (1, 1));

    e.swap_index(MultiIndex::from_lists(2, 0, &[("ads", "y.test\n")]).unwrap());
    assert_eq!(e.index_generation(), 2);
    assert!(!is_blocked(&ask(&e, &p, "x.test", TYPE_A).await));
    assert!(is_blocked(&ask(&e, &p, "y.test", TYPE_A).await));
}
