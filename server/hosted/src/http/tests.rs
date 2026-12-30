//! Proxy address handling and profile patch invariants.

use super::profiles::apply_patch;
use super::*;
use crate::store::ProfileConfig;
use axum::http::{HeaderName, HeaderValue};
use serde_json::{Map, Value};

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.insert(HeaderName::from_bytes(name.as_bytes()).unwrap(), HeaderValue::from_str(value).unwrap());
    }
    map
}

fn peer() -> Option<SocketAddr> {
    Some("198.51.100.99:4000".parse().unwrap())
}

#[test]
fn proxy_headers_are_ignored_unless_trusted() {
    let h = headers(&[("x-real-ip", "203.0.113.5"), ("x-forwarded-for", "203.0.113.6")]);
    assert_eq!(client_ip(&h, peer(), false), Some("198.51.100.99".parse().unwrap()));
}

#[test]
fn trusted_proxies_give_real_ip_then_the_leftmost_valid_forwarded_ip() {
    let real = headers(&[("x-real-ip", "203.0.113.5"), ("x-forwarded-for", "203.0.113.6")]);
    assert_eq!(client_ip(&real, peer(), true), Some("203.0.113.5".parse().unwrap()));

    let forwarded = headers(&[("x-forwarded-for", "junk, 203.0.113.7, 10.0.0.1")]);
    assert_eq!(client_ip(&forwarded, peer(), true), Some("203.0.113.7".parse().unwrap()));

    let bogus = headers(&[("x-forwarded-for", "junk")]);
    assert_eq!(client_ip(&bogus, peer(), true), Some("198.51.100.99".parse().unwrap()));
}

#[test]
fn no_socket_and_no_header_means_no_client_address() {
    assert_eq!(client_ip(&HeaderMap::new(), None, true), None);
}

#[test]
fn apply_patch_preserves_server_owned_log_fields() {
    let mut current = ProfileConfig::default();
    current.log_generation = 7;
    current.log_cleared_at = 1_700_000_123;
    let patch: Map<String, Value> = serde_json::from_value(json!({
        "name": "Home",
        "log_generation": 0,
        "log_cleared_at": 0
    }))
    .unwrap();
    let (next, _) = apply_patch(&current, &patch, &[]).unwrap();
    assert_eq!(next.name, "Home");
    assert_eq!(next.log_generation, 7);
    assert_eq!(next.log_cleared_at, 1_700_000_123);
}
