//! DNS over HTTPS (RFC 8484), with optional device labels.

use super::{bad_request, caller_ip, profile_missing, within, ApiError, AppState, Peer};
use crate::dns_server::MAX_MESSAGE;
use crate::engine::QueryOutcome;
use crate::mobileconfig::sanitize_device_label;
use crate::store::is_valid_profile_id;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use std::sync::Arc;

const MAX_DOH_B64_LEN: usize = (MAX_MESSAGE * 4 / 3) + 4;

#[derive(Deserialize)]
pub(super) struct DnsParam {
    dns: Option<String>,
}

pub(super) async fn doh_get_plain(
    State(s): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<DnsParam>,
) -> Response {
    doh_get_inner(&s, peer, &headers, &id, None, q).await
}

pub(super) async fn doh_get_device(
    State(s): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    Path((id, device)): Path<(String, String)>,
    Query(q): Query<DnsParam>,
) -> Response {
    doh_get_inner(&s, peer, &headers, &id, Some(device.as_str()), q).await
}

async fn doh_get_inner(
    s: &AppState,
    peer: Peer,
    headers: &HeaderMap,
    id: &str,
    device: Option<&str>,
    q: DnsParam,
) -> Response {
    let encoded = q.dns.unwrap_or_default();
    let trimmed = encoded.trim_end_matches('=');
    if trimmed.is_empty() || trimmed.len() > MAX_DOH_B64_LEN {
        return bad_request("dns must be a base64url DNS message.").into_response();
    }
    let query = match URL_SAFE_NO_PAD.decode(trimmed) {
        Ok(bytes) if (1..=MAX_MESSAGE).contains(&bytes.len()) => bytes,
        _ => return bad_request("dns must be a base64url DNS message.").into_response(),
    };
    answer_doh(s, peer, headers, id, device, &query).await
}

pub(super) async fn doh_post_plain(
    State(s): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    doh_post_inner(&s, peer, &headers, &id, None, body).await
}

pub(super) async fn doh_post_device(
    State(s): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    Path((id, device)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    doh_post_inner(&s, peer, &headers, &id, Some(device.as_str()), body).await
}

async fn doh_post_inner(
    s: &AppState,
    peer: Peer,
    headers: &HeaderMap,
    id: &str,
    device: Option<&str>,
    body: Bytes,
) -> Response {
    if body.len() > MAX_MESSAGE {
        return ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "DNS message too large.").into_response();
    }
    if body.is_empty() {
        return bad_request("Empty DNS message.").into_response();
    }
    answer_doh(s, peer, headers, id, device, &body).await
}

async fn answer_doh(
    s: &AppState,
    peer: Peer,
    headers: &HeaderMap,
    id: &str,
    raw_device: Option<&str>,
    query: &[u8],
) -> Response {
    let client = caller_ip(s, headers, peer);
    if !is_valid_profile_id(id) {
        if !within(&s.not_found_limiter, client) {
            return ApiError::new(StatusCode::TOO_MANY_REQUESTS, "Too many queries.").into_response();
        }
        return profile_missing().into_response();
    }
    if let Some(ip) = client {
        if !s.dns_limiter.allow(ip) {
            return ApiError::new(StatusCode::TOO_MANY_REQUESTS, "Too many queries.").into_response();
        }
    }
    if !s.engine.allow_profile_client(id, client) {
        return ApiError::new(StatusCode::TOO_MANY_REQUESTS, "Too many queries.").into_response();
    }
    let device = raw_device.and_then(sanitize_device_label);
    match s.engine.handle_query_with_transport(id, device.as_deref(), "DoH", query).await {
        QueryOutcome::UnknownProfile => {
            if !within(&s.not_found_limiter, client) {
                return ApiError::new(StatusCode::TOO_MANY_REQUESTS, "Too many queries.").into_response();
            }
            profile_missing().into_response()
        }
        QueryOutcome::Response(bytes) if bytes.is_empty() => bad_request("Could not answer query.").into_response(),
        QueryOutcome::Response(bytes) => {
            ([(header::CONTENT_TYPE, "application/dns-message"), (header::CACHE_CONTROL, "no-store")], bytes)
                .into_response()
        }
    }
}
