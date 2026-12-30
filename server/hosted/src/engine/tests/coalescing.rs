//! Concurrent cache misses, upstream errors and leader cancellation.

use super::*;

#[tokio::test]
async fn concurrent_cache_misses_coalesce_without_missed_wakeups() {
    let hits = Arc::new(AtomicU64::new(0));
    let hits_ref = hits.clone();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            hits_ref.fetch_add(1, Relaxed);
            let reply = plain(&buf[..n]);
            let socket_c = &socket;
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let _ = socket_c.send_to(&reply, peer).await;
        }
    });
    let store = store();
    let p = profile(&store, with_lists(&[]));
    let e = Arc::new(Engine::new(
        store,
        MultiIndex::empty(),
        Arc::new(DnsCache::new(1000)),
        Arc::new(UpstreamClient::new(Some(addr))),
        Vec::new(),
        "d.wdns.app".into(),
    ));
    let mut tasks = Vec::new();
    for id in 0..16u16 {
        let e = e.clone();
        let p = p.clone();
        tasks.push(tokio::spawn(async move {
            let q = query(id, "coalesce.example", TYPE_A);
            let QueryOutcome::Response(r) = e.handle_query(&p, None, &q).await else {
                panic!("expected response");
            };
            assert_eq!(u16::from_be_bytes([r[0], r[1]]), id);
            assert_eq!(addresses(&r), [ip("1.2.3.4")]);
        }));
    }
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for t in tasks {
            t.await.unwrap();
        }
    })
    .await
    .expect("coalesced callers must never hang on missed wakeup");
    assert_eq!(hits.load(Relaxed), 1, "concurrent misses should share one upstream query");
    assert!(e.inflight.is_empty());
}

#[tokio::test]
async fn failed_upstream_coalesces_without_stampede() {
    let hits = Arc::new(AtomicU64::new(0));
    let hits_ref = hits.clone();
    let started = Arc::new(Notify::new());
    let started_ref = started.clone();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((_n, _peer)) = socket.recv_from(&mut buf).await {
            hits_ref.fetch_add(1, Relaxed);
            started_ref.notify_one();
            // Intentionally never reply so the leader times out upstream.
        }
    });
    let store = store();
    let p = profile(&store, with_lists(&[]));
    let e = Arc::new(Engine::new(
        store,
        MultiIndex::empty(),
        Arc::new(DnsCache::new(1000)),
        Arc::new(UpstreamClient::new(Some(addr))),
        Vec::new(),
        "d.wdns.app".into(),
    ));
    let e_lead = e.clone();
    let p_lead = p.clone();
    let leader = tokio::spawn(async move {
        let q = query(0, "outage.example", TYPE_A);
        let QueryOutcome::Response(r) = e_lead.handle_query(&p_lead, None, &q).await else {
            panic!("expected response");
        };
        assert_eq!(rcode(&r), 2, "failed upstream should return SERVFAIL");
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), started.notified())
        .await
        .expect("leader should reach upstream");
    let mut tasks = vec![leader];
    for id in 1..16u16 {
        let e = e.clone();
        let p = p.clone();
        tasks.push(tokio::spawn(async move {
            let q = query(id, "outage.example", TYPE_A);
            let QueryOutcome::Response(r) = e.handle_query(&p, None, &q).await else {
                panic!("expected response");
            };
            assert_eq!(u16::from_be_bytes([r[0], r[1]]), id);
            assert_eq!(rcode(&r), 2, "coalesced followers should return SERVFAIL without retrying");
        }));
    }
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for t in tasks {
            t.await.unwrap();
        }
    })
    .await
    .expect("outage callers must finish in one upstream timeout");
    assert_eq!(hits.load(Relaxed), 1, "16 concurrent queries against failing upstream must hit upstream once");
    assert!(e.inflight.is_empty());
}

#[tokio::test]
async fn cancelled_leader_lets_follower_resolve_cleanly() {
    let hits = Arc::new(AtomicU64::new(0));
    let hits_ref = hits.clone();
    let first_arrived = Arc::new(Notify::new());
    let first_arrived_ref = first_arrived.clone();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let count = hits_ref.fetch_add(1, Relaxed) + 1;
            if count == 1 {
                first_arrived_ref.notify_one();
                // Hold the first request unanswered until the leader is cancelled.
                continue;
            }
            let _ = socket.send_to(&plain(&buf[..n]), peer).await;
        }
    });
    let store = store();
    let p = profile(&store, with_lists(&[]));
    let e = Arc::new(Engine::new(
        store,
        MultiIndex::empty(),
        Arc::new(DnsCache::new(1000)),
        Arc::new(UpstreamClient::new(Some(addr))),
        Vec::new(),
        "d.wdns.app".into(),
    ));
    let e_lead = e.clone();
    let p_lead = p.clone();
    let leader = tokio::spawn(async move {
        let q = query(1, "cancel.example", TYPE_A);
        let _ = e_lead.handle_query(&p_lead, None, &q).await;
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), first_arrived.notified())
        .await
        .expect("leader should reach upstream");
    let e_follow = e.clone();
    let p_follow = p.clone();
    let follower = tokio::spawn(async move {
        let q = query(2, "cancel.example", TYPE_A);
        let QueryOutcome::Response(r) = e_follow.handle_query(&p_follow, None, &q).await else {
            panic!("expected response");
        };
        assert_eq!(u16::from_be_bytes([r[0], r[1]]), 2);
        assert_eq!(addresses(&r), [ip("1.2.3.4")]);
    });
    // Wait until the follower has cloned the inflight entry (map + leader + follower = 3).
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if e.inflight.iter().any(|entry| Arc::strong_count(entry.value()) >= 3) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("follower should join inflight entry");
    leader.abort();
    let _ = leader.await;
    tokio::time::timeout(std::time::Duration::from_secs(5), follower)
        .await
        .expect("follower must recover after cancelled leader")
        .unwrap();
    assert_eq!(hits.load(Relaxed), 2, "follower should retry upstream after cancelled leader");
    assert!(e.inflight.is_empty());
}

#[tokio::test]
async fn uncacheable_upstream_responses_coalesce_without_amplification() {
    for (label, mode) in [("servfail", 2u8), ("truncated", 0u8), ("ttl0", 1u8)] {
        let hits = Arc::new(AtomicU64::new(0));
        let hits_ref = hits.clone();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                hits_ref.fetch_add(1, Relaxed);
                let reply = match mode {
                    2 => {
                        let mut r = buf[..n].to_vec();
                        r[2] |= 0x80;
                        r[3] = (r[3] & 0xf0) | 2;
                        r
                    }
                    0 => {
                        let mut r = plain(&buf[..n]);
                        r[2] |= 0x02; // TC=1
                        r
                    }
                    _ => respond(&buf[..n], &[(TYPE_A, 0, vec![1, 2, 3, 4])]),
                };
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                let _ = socket.send_to(&reply, peer).await;
            }
        });
        let store = store();
        let p = profile(&store, with_lists(&[]));
        let e = Arc::new(Engine::new(
            store,
            MultiIndex::empty(),
            Arc::new(DnsCache::new(1000)),
            Arc::new(UpstreamClient::new(Some(addr))),
            Vec::new(),
            "d.wdns.app".into(),
        ));
        let mut tasks = Vec::new();
        for id in 0..16u16 {
            let e = e.clone();
            let p = p.clone();
            tasks.push(tokio::spawn(async move {
                let q = query(id, "NoCaChE.example", TYPE_A);
                let QueryOutcome::Response(r) = e.handle_query(&p, None, &q).await else {
                    panic!("expected response");
                };
                assert_eq!(u16::from_be_bytes([r[0], r[1]]), id);
                assert_eq!(&r[12..q.len()], &q[12..], "{label}: question casing preserved");
            }));
        }
        for t in tasks {
            tokio::time::timeout(std::time::Duration::from_secs(5), t).await.unwrap().unwrap();
        }
        assert_eq!(hits.load(Relaxed), 1, "{label}: 16 concurrent misses must send 1 upstream query");
        assert!(e.inflight.is_empty());
    }
}
