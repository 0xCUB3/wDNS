//! URL validation, HTTP framing, cache persistence and download limits.

use super::url::resolve_redirect;
use super::*;
use std::net::IpAddr;
use std::time::Duration;

#[test]
fn validates_https_urls_and_rejects_bad_inputs() {
    let (url, parsed) = validate_custom_url("  https://Example.COM/list.txt#frag  ").unwrap();
    assert_eq!(url, "https://example.com/list.txt");
    assert_eq!(parsed.host, "example.com");
    assert_eq!(parsed.port, 443);
    assert_eq!(parsed.path_and_query, "/list.txt");

    assert!(validate_custom_url("http://example.com/list.txt").is_err());
    assert!(validate_custom_url("https://example.com:8443/list.txt").is_err());
    assert!(validate_custom_url("https://user:pass@example.com/list.txt").is_err());
    assert!(validate_custom_url("https://localhost/list.txt").is_err());
    assert!(validate_custom_url("https://127.0.0.1/list.txt").is_err());
    assert!(validate_custom_url("https://169.254.169.254/latest/meta-data/").is_err());
    assert!(validate_custom_url("https://10.0.0.1/list.txt").is_err());
    assert!(validate_custom_url("https://[::1]/list.txt").is_err());
    assert!(validate_custom_url("https://example.com/has space").is_err());
    assert!(validate_custom_url("https://example.com\\@127.0.0.1/list.txt").is_err());
    assert!(validate_custom_url("").is_err());
}

#[test]
fn public_ip_rejects_private_loopback_metadata_and_cgnat() {
    for bad in [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.1.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "::1",
        "::",
        "fc00::1",
        "fd00:ec2::254",
        "fe80::1",
        "2001:db8::1",
        "2001::1",
        "2001:2::1",
        "2001:20::1",
        "2002:7f00:1::",
        "2002:a9fe:a9fe::",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:1.1.1.1",
    ] {
        let ip: IpAddr = bad.parse().unwrap();
        assert!(!is_public_ip(ip), "{bad} should be rejected");
    }
    for good in ["1.1.1.1", "93.184.216.34", "185.199.108.133", "2606:4700:4700::1111"] {
        let ip: IpAddr = good.parse().unwrap();
        assert!(is_public_ip(ip), "{good} should be public");
    }
}

#[test]
fn resolves_redirects_safely() {
    let base = ParsedUrl { host: "example.com".into(), port: 443, path_and_query: "/a/b.txt".into() };
    assert_eq!(resolve_redirect(&base, "/raw/list.txt").unwrap(), "https://example.com/raw/list.txt");
    assert_eq!(resolve_redirect(&base, "c.txt").unwrap(), "https://example.com/a/c.txt");
    assert_eq!(resolve_redirect(&base, "https://cdn.example.net/x.txt").unwrap(), "https://cdn.example.net/x.txt");
    assert_eq!(resolve_redirect(&base, "HTTPS://cdn.example.net/x.txt").unwrap(), "HTTPS://cdn.example.net/x.txt");
    assert!(resolve_redirect(&base, "http://example.com/downgrade.txt").is_err());
    assert!(resolve_redirect(&base, "HTTP://example.com/downgrade.txt").is_err());
    assert!(resolve_redirect(&base, "ftp://example.com/file.txt").is_err());

    let v6_base = ParsedUrl { host: "2606:4700:4700::1111".into(), port: 443, path_and_query: "/a/b.txt".into() };
    assert_eq!(resolve_redirect(&v6_base, "/raw.txt").unwrap(), "https://[2606:4700:4700::1111]/raw.txt");
}

#[tokio::test]
async fn rejects_malformed_and_conflicting_http_framing() {
    let bad_cl = b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\nhi";
    assert!(read_http_response(&mut std::io::Cursor::new(&bad_cl[..]), 1024).await.is_err());

    let dup_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\nabcd";
    assert!(read_http_response(&mut std::io::Cursor::new(&dup_cl[..]), 1024).await.is_err());

    let te_cl = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
    assert!(read_http_response(&mut std::io::Cursor::new(&te_cl[..]), 1024).await.is_err());

    let bad_term = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcxx0\r\n\r\n";
    assert!(read_http_response(&mut std::io::Cursor::new(&bad_term[..]), 1024).await.is_err());
}

#[tokio::test]
async fn parses_chunked_http_and_enforces_size_limit() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let mut cursor = std::io::Cursor::new(&raw[..]);
    let HttpOutcome::Body { bytes, .. } = read_http_response(&mut cursor, 1024).await.unwrap() else {
        panic!("expected body");
    };
    assert_eq!(bytes, b"hello world");

    let mut cursor_small = std::io::Cursor::new(&raw[..]);
    assert!(read_http_response(&mut cursor_small, 8).await.is_err());
}

#[tokio::test]
async fn compiles_persists_reloads_and_gcs_custom_lists() {
    let dir = tempfile::tempdir().unwrap();
    let fetcher: FetchFn =
        Arc::new(|_url| Box::pin(async { Ok("||tracker.example.org^\n@@||ok.tracker.example.org^\n".to_owned()) }));
    let mgr = CustomListManager::with_fetcher(Some(dir.path().to_path_buf()), fetcher.clone());
    let url = "https://example.org/custom.txt";
    let id = custom_list_id(url);
    let status = mgr.ensure_loaded(&id, url).await.unwrap();
    assert_eq!(status.domains, 2);
    let idx = mgr.get_index(&id).unwrap();
    assert_ne!(idx.lookup_masks("tracker.example.org", 1).block, 0);
    assert_ne!(idx.lookup_masks("ok.tracker.example.org", 1).allow, 0);

    // Fresh manager reloads from disk without calling fetcher.
    let fail_fetcher: FetchFn = Arc::new(|_| Box::pin(async { Err("should not fetch".into()) }));
    let mgr2 = CustomListManager::with_fetcher(Some(dir.path().to_path_buf()), fail_fetcher);
    let missing = mgr2.load_from_disk(&[CustomList { id: id.clone(), url: url.to_owned() }]);
    assert!(missing.is_empty());
    assert_ne!(mgr2.get_index(&id).unwrap().lookup_masks("tracker.example.org", 1).block, 0);

    // GC evicts unreferenced list from memory and disk.
    mgr2.gc(&HashSet::new());
    assert!(mgr2.get_index(&id).is_none());
    assert!(!dir.path().join(format!("{id}.wdnm")).exists());
}

#[tokio::test]
async fn rejects_truncated_content_length_body() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nContent-Type: text/plain\r\n\r\nshort";
    let mut cursor = std::io::Cursor::new(&raw[..]);
    let err = read_http_response(&mut cursor, 1024).await.err().expect("truncated body must fail");
    assert!(err.contains("before full response"), "{err}");
}

#[tokio::test]
async fn zero_domain_refresh_keeps_previous_index_and_cleans_inflight() {
    let calls = Arc::new(AtomicU64::new(0));
    let calls_ref = calls.clone();
    let fetcher: FetchFn = Arc::new(move |_| {
        let n = calls_ref.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move {
            match n {
                0 => Ok("||keep-me.example.org^\n".to_owned()),
                1 => Ok("# only comments\n".to_owned()),
                _ => Err("boom".to_owned()),
            }
        })
    });
    let mgr = CustomListManager::with_fetcher(None, fetcher);
    let url = "https://example.org/flaky.txt";
    let id = custom_list_id(url);

    assert_eq!(mgr.ensure_loaded(&id, url).await.unwrap().domains, 1);
    assert!(mgr.inflight.is_empty());

    // Mark stale and refresh with an empty (0-domain) list.
    let mut status = mgr.status(&id).unwrap();
    status.updated_at = 0;
    let index = mgr.get_index(&id).unwrap();
    let byte_size = index.as_bytes().len();
    mgr.entries.insert(id.clone(), Arc::new(CachedList { index, byte_size, status }));
    mgr.refresh_and_gc(&[CustomList { id: id.clone(), url: url.to_owned() }]).await;

    assert_eq!(mgr.status(&id).unwrap().domains, 1);
    assert!(mgr.status(&id).unwrap().error.as_deref().unwrap_or("").contains("empty"));
    assert_ne!(mgr.get_index(&id).unwrap().lookup_masks("keep-me.example.org", 1).block, 0);
    assert!(mgr.inflight.is_empty());

    // Failed initial load must also clean up inflight and capacity reservation.
    let bad_url = "https://example.org/missing.txt";
    let bad_id = custom_list_id(bad_url);
    assert!(mgr.ensure_loaded(&bad_id, bad_url).await.is_err());
    assert!(mgr.inflight.is_empty());
    assert!(lock(&mgr.reserved_new).is_empty());
}

#[tokio::test]
async fn fetch_semaphore_bounds_concurrent_downloads() {
    let active = Arc::new(AtomicU64::new(0));
    let peak = Arc::new(AtomicU64::new(0));
    let active_ref = active.clone();
    let peak_ref = peak.clone();
    let fetcher: FetchFn = Arc::new(move |_url| {
        let a = active_ref.clone();
        let p = peak_ref.clone();
        Box::pin(async move {
            let now = a.fetch_add(1, Ordering::Relaxed) + 1;
            p.fetch_max(now, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(30)).await;
            a.fetch_sub(1, Ordering::Relaxed);
            Ok("||example.org^\n".to_owned())
        })
    });
    let mgr = Arc::new(CustomListManager::with_fetcher(None, fetcher));
    let mut tasks = Vec::new();
    for i in 0..12 {
        let mgr = mgr.clone();
        tasks.push(tokio::spawn(async move {
            let url = format!("https://example.org/list-{i}.txt");
            let id = custom_list_id(&url);
            mgr.ensure_loaded(&id, &url).await.unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert!(peak.load(Ordering::Relaxed) <= MAX_CONCURRENT_FETCHES as u64);
    assert_eq!(mgr.len(), 12);
}
