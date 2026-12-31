//! The HTTP front end: the portal and its API, the RFC 8484 DNS-over-HTTPS
//! endpoints, the bookmarkable link endpoint, and the health check.

mod activity;
mod devices;
mod doh;
mod portal;
mod profiles;
#[cfg(test)]
mod tests;

use activity::{check_connection, clear_logs, explain, get_logs, reset_stats};
use devices::{link_by_token, link_ip, mobileconfig_file, rotate_link_token, unlink_ip};
use doh::{doh_get_device, doh_get_plain, doh_post_device, doh_post_plain};
pub(crate) use portal::ready;
use portal::{app_js, health, index, info, metrics, style_css};
use profiles::{create_profile, delete_profile, get_profile, patch_profile, pause, suspend};

use crate::cluster::Cluster;
use crate::config::{CatalogEntry, Config};
use crate::dns_server::MAX_MESSAGE;
use crate::engine::Engine;
use crate::ratelimit::RateLimiter;
use crate::store::{is_valid_profile_id, Store, StoreError};
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{middleware, Json, Router};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const MAX_API_BODY_BYTES: usize = 256 * 1024;

/// Client addresses each rate limiter tracks at once.
const LIMITER_KEYS: usize = 100_000;

pub struct AppState {
    pub config: Config,
    pub catalog: Vec<CatalogEntry>,
    pub store: Arc<Store>,
    pub engine: Arc<Engine>,
    /// The other nodes; none unless this one is part of a cluster.
    pub cluster: Cluster,
    /// Set to true when graceful shutdown starts so `/ready` immediately returns 503.
    pub draining: Arc<AtomicBool>,
    /// Profile creation: 10 an hour per client, bursts of 10.
    pub create_limiter: Arc<RateLimiter>,
    /// DNS queries over DoH, UDP and TCP: 200 a second per client, bursts of 400.
    pub dns_limiter: Arc<RateLimiter>,
    /// Custom list fetches: 20 an hour per client, bursts of 10.
    pub custom_list_limiter: Arc<RateLimiter>,
    /// Bookmarkable link refreshes: 60 an hour per client, bursts of 20.
    pub link_limiter: Arc<RateLimiter>,
    /// Profile updates: 30 a minute per client, bursts of 30.
    pub patch_limiter: Arc<RateLimiter>,
    /// Unknown profile 404 probes: 1 a second per client, bursts of 10.
    pub not_found_limiter: Arc<RateLimiter>,
}

impl AppState {
    pub fn new(config: Config, catalog: Vec<CatalogEntry>, store: Arc<Store>, engine: Arc<Engine>) -> Self {
        store.set_link_ttl(config.linked_ip_ttl_secs);
        engine.blocked_cidrs.store(Arc::new(config.blocked_cidrs.clone()));
        Self {
            config,
            catalog,
            store,
            engine,
            cluster: Cluster::default(),
            draining: Arc::new(AtomicBool::new(false)),
            create_limiter: Arc::new(RateLimiter::new(10.0 / 3600.0, 10.0, LIMITER_KEYS)),
            dns_limiter: Arc::new(RateLimiter::new(200.0, 400.0, LIMITER_KEYS)),
            custom_list_limiter: Arc::new(RateLimiter::new(20.0 / 3600.0, 10.0, LIMITER_KEYS)),
            link_limiter: Arc::new(RateLimiter::new(60.0 / 3600.0, 20.0, LIMITER_KEYS)),
            patch_limiter: Arc::new(RateLimiter::new(30.0 / 60.0, 30.0, LIMITER_KEYS)),
            not_found_limiter: Arc::new(RateLimiter::new(1.0, 10.0, LIMITER_KEYS)),
        }
    }
}

/// The client's address. With `trust_proxy`, `X-Real-IP` wins, then the leftmost
/// valid address in `X-Forwarded-For`. Otherwise, or when neither header has one,
/// it is the socket's peer.
pub fn client_ip(headers: &HeaderMap, connect: Option<SocketAddr>, trust_proxy: bool) -> Option<IpAddr> {
    if trust_proxy {
        let real: Option<IpAddr> = header_text(headers, "x-real-ip").and_then(|v| v.trim().parse().ok());
        let forwarded: Option<IpAddr> =
            header_text(headers, "x-forwarded-for").and_then(|v| v.split(',').find_map(|hop| hop.trim().parse().ok()));
        if let Some(ip) = real.or(forwarded) {
            return Some(ip);
        }
    }
    connect.map(|addr| addr.ip())
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

/// The socket peer, when the server supplies one. Served through
/// `into_make_service_with_connect_info`; absent in tests that call the router directly.
/// Never rejects, which is why it isn't `Option<ConnectInfo<_>>` (axum 0.8 has no such extractor).
struct Peer(Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for Peer {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Infallible> {
        Ok(Peer(parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|info| info.0)))
    }
}

fn caller_ip(s: &AppState, headers: &HeaderMap, peer: Peer) -> Option<IpAddr> {
    client_ip(headers, peer.0, s.config.trust_proxy)
}

/// False only when `ip` is known and its bucket is empty.
fn within(limiter: &RateLimiter, ip: Option<IpAddr>) -> bool {
    match ip {
        Some(ip) => limiter.allow(ip),
        None => true,
    }
}

type ApiResult<T> = Result<T, ApiError>;

/// Failed API calls and DoH requests answer `{ "error": message }` with `status`.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }
}

fn bad_request(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, message)
}

fn profile_missing() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "Profile not found.")
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::NotFound => profile_missing(),
            StoreError::Suspended => ApiError::new(StatusCode::FORBIDDEN, "This profile is suspended."),
            StoreError::Conflict => {
                ApiError::new(StatusCode::CONFLICT, "This IP address is already linked to another profile.")
            }
            // The message can hold stored addresses, so only the fact is logged.
            _ => {
                tracing::error!("store operation failed");
                ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
            }
        }
    }
}

async fn run_db<T: Send + 'static, E: Into<ApiError> + Send + 'static>(
    f: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> ApiResult<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal error."))?
        .map_err(Into::into)
}

impl From<serde_json::Error> for ApiError {
    fn from(_: serde_json::Error) -> Self {
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")
    }
}

fn parse_json<T: DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    serde_json::from_slice(body).map_err(|e| bad_request(format!("Invalid JSON: {e}")))
}

/// An empty body means the default value.
fn optional_json<T: DeserializeOwned + Default>(body: &[u8]) -> ApiResult<T> {
    if body.iter().all(u8::is_ascii_whitespace) {
        Ok(T::default())
    } else {
        parse_json(body)
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    header_text(headers, header::AUTHORIZATION.as_str())?.strip_prefix("Bearer ")
}

/// Checks the admin token before revealing whether a profile exists, so callers
/// cannot enumerate profile IDs with unauthenticated requests.
fn authorize(s: &AppState, id: &str, token: Option<&str>) -> ApiResult<()> {
    let valid = match token {
        Some(token) if is_valid_profile_id(id) => s.store.verify_admin(id, token)?,
        _ => false,
    };
    if valid && s.store.get_hot(id).is_some_and(|hot| hot.config.suspended) {
        Err(StoreError::Suspended.into())
    } else if valid {
        Ok(())
    } else {
        Err(ApiError::new(StatusCode::UNAUTHORIZED, "Unauthorized."))
    }
}

fn link_url(config: &Config, token: &str) -> String {
    format!("https://{}/api/link/{token}", config.portal_host)
}

async fn security_headers(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.entry(header::X_CONTENT_TYPE_OPTIONS).or_insert(HeaderValue::from_static("nosniff"));
    headers.entry(header::REFERRER_POLICY).or_insert(HeaderValue::from_static("no-referrer"));
    resp
}

async fn check_network(
    State(s): State<Arc<AppState>>,
    peer: Peer,
    request: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    if caller_ip(&s, request.headers(), peer).is_some_and(|ip| s.engine.blocked_cidrs.load().contains(ip)) {
        return ApiError::new(StatusCode::FORBIDDEN, "Service unavailable in this region.").into_response();
    }
    next.run(request).await
}

pub fn router(state: Arc<AppState>) -> Router {
    let network = middleware::from_fn_with_state(state.clone(), check_network);
    let doh_routes = Router::new()
        .route("/dns-query/{id}", get(doh_get_plain).post(doh_post_plain))
        .route("/dns-query/{id}/{device}", get(doh_get_device).post(doh_post_device))
        .route("/{id}", get(doh_get_plain).post(doh_post_plain))
        .route("/{id}/{device}", get(doh_get_device).post(doh_post_device))
        .layer(DefaultBodyLimit::max(MAX_MESSAGE));

    // A replica answers DNS only. The portal and its API are the primary's.
    if state.cluster.is_replica() {
        return Router::new()
            .route("/health", get(health))
            .route("/ready", get(ready))
            .route("/metrics", get(metrics))
            .merge(doh_routes)
            .layer(network)
            .layer(middleware::map_response(security_headers))
            .with_state(state);
    }

    let mut portal = Router::new();
    if state.config.admin_token.is_some() {
        portal = portal.route("/api/admin/profiles/{id}/suspend", post(suspend));
    }
    portal
        .route("/", get(index))
        .route("/style.css", get(style_css))
        .route("/app.js", get(app_js))
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/metrics", get(metrics))
        .route("/api/info", get(info))
        .route("/api/profiles", post(create_profile))
        .route("/api/profiles/{id}", get(get_profile).patch(patch_profile).delete(delete_profile))
        .route("/api/profiles/{id}/pause", post(pause))
        .route("/api/profiles/{id}/link-ip", post(link_ip).delete(unlink_ip))
        .route("/api/profiles/{id}/rotate-link-token", post(rotate_link_token))
        .route("/api/profiles/{id}/logs", get(get_logs).delete(clear_logs))
        .route("/api/profiles/{id}/stats/reset", post(reset_stats))
        .route("/api/profiles/{id}/explain", get(explain))
        .route("/api/profiles/{id}/check", get(check_connection))
        .route("/api/profiles/{id}/apple.mobileconfig", post(mobileconfig_file))
        .route("/api/link/{token}", get(link_by_token).post(link_by_token))
        .merge(doh_routes)
        .layer(network)
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .layer(middleware::map_response(security_headers))
        .with_state(state)
}
