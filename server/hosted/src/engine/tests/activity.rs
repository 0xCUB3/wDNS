//! Opt-in logging, in-flight clears and anonymous connection probes.

use super::*;

#[tokio::test]
async fn query_log_is_opt_in_newest_first_capped_and_clearable() {
    let store = store();
    let off = profile(&store, with_lists(&["ads"]));
    let mut cfg = with_lists(&["ads"]);
    cfg.log_enabled = true;
    let on = profile(&store, cfg);
    let e = engine(store, &[("ads", "*.blocked.example\n")], plain).await;

    ask(&e, &off, "x.blocked.example", TYPE_A).await;
    assert!(e.logs(&off).is_empty());
    assert_eq!(e.stats(&off).blocked, 1);

    for i in 0..=MAX_LOG_ENTRIES {
        ask(&e, &on, &format!("n{i}.blocked.example"), TYPE_A).await;
    }
    let logs = e.logs(&on);
    assert_eq!(logs.len(), MAX_LOG_ENTRIES);
    assert_eq!(logs[0].domain, format!("n{MAX_LOG_ENTRIES}.blocked.example"));
    assert_eq!(logs.last().unwrap().domain, "n1.blocked.example");
    assert_eq!((logs[0].action.as_str(), logs[0].reason.as_str(), logs[0].qtype.as_str()), ("blocked", "list", "A"));
    assert_eq!(logs[0].lists, ["ads"]);
    let stats = e.stats(&on);
    assert_eq!((stats.queries, stats.blocked), (MAX_LOG_ENTRIES as u64 + 1, MAX_LOG_ENTRIES as u64 + 1));

    e.clear_logs(&on);
    assert!(e.logs(&on).is_empty());
    e.purge_profile_memory(&on);
    assert_eq!(e.stats(&on).queries, 0);
}

#[tokio::test]
async fn logs_keep_device_labels_and_never_addresses() {
    let store = store();
    let mut cfg = with_lists(&["ads"]);
    cfg.log_enabled = true;
    let p = profile(&store, cfg);
    let e = engine(store, &[("ads", "blocked.example\n")], plain).await;
    e.handle_query(&p, Some("kids-ipad"), &query(1, "blocked.example", TYPE_A)).await;
    e.handle_query(&p, Some("192.168.1.5"), &query(2, "blocked.example", TYPE_A)).await;
    let logs = e.logs(&p);
    assert_eq!(logs[0].device, None);
    assert_eq!(logs[1].device.as_deref(), Some("kids-ipad"));
}

#[tokio::test]
async fn disabled_and_cleared_log_drops_inflight_query_even_after_reenable() {
    let started = Arc::new(Notify::new());
    let started_ref = started.clone();
    let release = Arc::new(Notify::new());
    let release_ref = release.clone();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let name = dns::question(&buf[..n]).map(|q| q.name).unwrap_or_default();
            if name == "secret.example" {
                started_ref.notify_one();
                release_ref.notified().await;
            }
            let _ = socket.send_to(&plain(&buf[..n]), peer).await;
        }
    });
    let store = store();
    let mut cfg_on = with_lists(&[]);
    cfg_on.log_enabled = true;
    let p = profile(&store, cfg_on.clone());
    let e = Arc::new(Engine::new(
        store.clone(),
        MultiIndex::empty(),
        Arc::new(DnsCache::new(1000)),
        Arc::new(UpstreamClient::new(Some(addr))),
        Vec::new(),
        "d.wdns.app".into(),
    ));

    // Seed an entry and verify an ordinary true -> true edit preserves the buffer.
    ask(&e, &p, "keep.example", TYPE_A).await;
    let mut cfg_edit = cfg_on.clone();
    cfg_edit.name = "Renamed".into();
    store.update_config(&p, cfg_edit).unwrap();
    assert_eq!(e.logs(&p).len(), 1);
    assert_eq!(e.logs(&p)[0].domain, "keep.example");

    // Start a slow query with log_enabled = true and hold it in upstream.
    let e_q = e.clone();
    let p_q = p.clone();
    let inflight = tokio::spawn(async move {
        ask(&e_q, &p_q, "secret.example", TYPE_A).await;
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), started.notified())
        .await
        .expect("query should reach upstream");
    let mut cfg_off = cfg_on.clone();
    cfg_off.log_enabled = false;
    store.update_config(&p, cfg_off).unwrap();
    e.clear_logs(&p);
    store.update_config(&p, cfg_on.clone()).unwrap();

    release.notify_one();
    inflight.await.unwrap();
    assert!(e.logs(&p).is_empty(), "stale pre-disable entry must not resurface after re-enable");

    // A new query after re-enable is logged normally.
    ask(&e, &p, "after.example", TYPE_A).await;
    let logs = e.logs(&p);
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].domain, "after.example");

    // Absorbing replica logs from an older log_generation drops stale entries
    // even when their timestamp matches the current second, while keeping current ones.
    let mut cfg_gen2 = cfg_on.clone();
    cfg_gen2.log_generation = 2;
    store.update_config(&p, cfg_gen2).unwrap();
    let now = unix_secs();
    e.absorb(
        &p,
        ProfileStats { queries: 2, blocked: 0 },
        vec![
            LogEntry {
                ts: now,
                log_generation: 1,
                domain: "stale.example".into(),
                qtype: "A".into(),
                device: None,
                action: "allowed".into(),
                reason: "forwarded".into(),
                lists: Vec::new(),
            },
            LogEntry {
                ts: now,
                log_generation: 2,
                domain: "fresh.example".into(),
                qtype: "A".into(),
                device: None,
                action: "allowed".into(),
                reason: "forwarded".into(),
                lists: Vec::new(),
            },
        ],
    );
    let absorbed = e.logs(&p);
    assert_eq!(absorbed.len(), 1);
    assert_eq!(absorbed[0].domain, "fresh.example");
}

#[tokio::test]
async fn nonce_probe_returns_nxdomain_without_upstream_log_or_stats() {
    let hits = Arc::new(AtomicU64::new(0));
    let hits_ref = hits.clone();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            hits_ref.fetch_add(1, Relaxed);
            let _ = socket.send_to(&plain(&buf[..n]), peer).await;
        }
    });
    let store = store();
    let mut cfg = with_lists(&[]);
    cfg.log_enabled = true;
    let a = profile(&store, cfg);
    let b = profile(&store, with_lists(&[]));
    let e = Engine::new(
        store,
        MultiIndex::empty(),
        Arc::new(DnsCache::new(1000)),
        Arc::new(UpstreamClient::new(Some(addr))),
        Vec::new(),
        "D.WDNS.APP.".into(),
    );
    let nonce = "0123456789abcdef";
    let q = query(9, &format!("c-{nonce}.d.wdns.app"), TYPE_A);
    let QueryOutcome::Response(resp) = e.handle_query_with_transport(&a, Some("phone"), "DoH", &q).await else {
        panic!("expected response");
    };
    assert_eq!(rcode(&resp), 3, "probe must return NXDOMAIN");
    assert_eq!(hits.load(Relaxed), 0, "probe must not hit upstream");
    assert_eq!(e.stats(&a).queries, 0, "probe must not increment stats");
    assert!(e.logs(&a).is_empty(), "probe must not write query log");

    assert_eq!(
        e.check_probe(&a, nonce),
        ProbeCheck { connected: true, same_profile: true, device: Some("phone".into()), transport: Some("DoH") }
    );
    assert_eq!(
        e.check_probe(&b, nonce),
        ProbeCheck { connected: true, same_profile: false, device: None, transport: None }
    );
    assert_eq!(
        e.check_probe(&a, "fedcba9876543210"),
        ProbeCheck { connected: false, same_profile: false, device: None, transport: None }
    );
    assert!(!is_valid_nonce("0123456789ABCDE0"));
    assert!(!is_valid_nonce("short"));
}

#[test]
fn probe_map_stays_bounded_at_max_entries() {
    let e = Engine::new(
        store(),
        MultiIndex::empty(),
        Arc::new(DnsCache::new(10)),
        Arc::new(UpstreamClient::new(None)),
        Vec::new(),
        "d.wdns.app".into(),
    );
    for i in 0..(PROBE_MAX_ENTRIES + 16) {
        e.record_probe(&format!("{i:016x}"), "abc123", None, "DoH");
    }
    assert_eq!(e.probes.len(), PROBE_MAX_ENTRIES);
    assert!(!e.check_probe("abc123", &format!("{:016x}", 0)).connected);
    assert!(e.check_probe("abc123", &format!("{:016x}", PROBE_MAX_ENTRIES + 15)).same_profile);
}
