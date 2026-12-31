//! Portal assets, public catalog, readiness and loopback metrics.

use super::{ApiError, AppState, Peer};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::sync::atomic::Ordering::{Acquire, Relaxed};
use std::sync::Arc;

const INDEX_HTML: &str = include_str!("../../static/index.html");
const STYLE_CSS: &str = include_str!("../../static/style.css");
const APP_JS: &str = include_str!("../../static/app.js");

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        body,
    )
        .into_response()
}

pub(super) async fn index() -> Response {
    asset("text/html; charset=utf-8", INDEX_HTML)
}

pub(super) async fn style_css() -> Response {
    asset("text/css; charset=utf-8", STYLE_CSS)
}

pub(super) async fn app_js() -> Response {
    asset("application/javascript; charset=utf-8", APP_JS)
}

pub(super) async fn health(State(s): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "index_generation": s.engine.index_generation(),
        "lists": s.engine.index_list_count(),
    }))
}

pub(crate) async fn ready(State(s): State<Arc<AppState>>) -> Response {
    let draining = s.draining.load(Acquire);
    let lists = s.engine.index_list_count();
    let sync_age = s.cluster.sync_age();
    // A replica without the profiles would refuse every device.
    let is_ready = !draining && lists > 0 && (sync_age.is_some() || !s.cluster.is_replica());
    let status = if is_ready { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    (
        status,
        Json(json!({
            "ready": is_ready,
            "draining": draining,
            "sync_age": sync_age,
            "index_generation": s.engine.index_generation(),
            "lists": lists,
        })),
    )
        .into_response()
}

/// Aggregate Prometheus-format counters, restricted to direct loopback callers
/// (never served through a reverse proxy). Contains zero PII or IP addresses.
pub(super) async fn metrics(State(s): State<Arc<AppState>>, peer: Peer, headers: HeaderMap) -> Response {
    let is_direct_loopback = peer.0.is_some_and(|addr| addr.ip().is_loopback())
        && !headers.contains_key("x-forwarded-for")
        && !headers.contains_key("x-real-ip");
    if !is_direct_loopback {
        return ApiError::new(StatusCode::FORBIDDEN, "Forbidden.").into_response();
    }
    let m = s.engine.metrics();
    let ready_val = u8::from(!s.draining.load(Relaxed) && m.index_lists > 0);
    let body = format!(
        "# TYPE wdns_ready gauge\nwdns_ready {ready_val}\n\
         # TYPE wdns_queries_total counter\nwdns_queries_total {}\n\
         # TYPE wdns_blocked_total counter\nwdns_blocked_total {}\n\
         # TYPE wdns_cache_hits_total counter\nwdns_cache_hits_total {}\n\
         # TYPE wdns_cache_misses_total counter\nwdns_cache_misses_total {}\n\
         # TYPE wdns_upstream_errors_total counter\nwdns_upstream_errors_total {}\n\
         # TYPE wdns_cache_entries gauge\nwdns_cache_entries {}\n\
         # TYPE wdns_custom_lists_total gauge\nwdns_custom_lists_total {}\n\
         # TYPE wdns_profiles_total gauge\nwdns_profiles_total {}\n\
         # TYPE wdns_index_generation gauge\nwdns_index_generation {}\n\
         # TYPE wdns_index_lists gauge\nwdns_index_lists {}\n",
        m.queries,
        m.blocked,
        m.cache_hits,
        m.cache_misses,
        m.upstream_errors,
        m.cache_entries,
        m.custom_lists,
        m.profiles,
        m.index_generation,
        m.index_lists,
    );
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8"), (header::CACHE_CONTROL, "no-store")], body)
        .into_response()
}

fn build_version() -> (&'static str, Option<&'static str>) {
    let pkg = env!("CARGO_PKG_VERSION");
    let commit = option_env!("WDNS_BUILD_COMMIT")
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 16 && s.chars().all(|c| c.is_ascii_hexdigit()));
    (pkg, commit)
}

pub(super) async fn info(State(s): State<Arc<AppState>>) -> Json<Value> {
    let counts = s.engine.index_list_counts();
    let (version, commit) = build_version();
    let catalog: Vec<Value> = s
        .catalog
        .iter()
        .map(|entry| {
            let mut item = serde_json::to_value(entry).unwrap_or_else(|_| json!({}));
            if let Some(obj) = item.as_object_mut() {
                obj.insert("domains".into(), json!(counts.get(&entry.id).copied().unwrap_or(0)));
            }
            item
        })
        .collect();
    Json(json!({
        "version": version,
        "commit": commit,
        "dns_host": s.config.dns_host,
        "portal_host": s.config.portal_host,
        "invite_required": s.config.invite_code.is_some(),
        "ipv4": s.config.public_ipv4,
        "ipv6": s.config.public_ipv6,
        "index_generation": s.engine.index_generation(),
        "catalog": catalog,
    }))
}
