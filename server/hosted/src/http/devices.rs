//! Manage linked addresses and generate device configuration profiles.

use super::{
    authorize, bad_request, bearer, caller_ip, header_text, link_url, optional_json, profile_missing, run_db, within,
    ApiError, ApiResult, AppState, Peer,
};
use crate::mobileconfig::{self, sanitize_device_label, MobileConfigParams, MobileConfigProto};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;

const MAX_EXCLUDE_WIFI: usize = 50;
const MAX_SSID_CHARS: usize = 64;

fn requested_ip(requested: Option<String>, caller: Option<IpAddr>) -> ApiResult<IpAddr> {
    match requested {
        Some(text) => text.trim().parse().map_err(|_| bad_request("Invalid IP address.")),
        None => caller.ok_or_else(|| bad_request("Could not determine a client address.")),
    }
}

fn linked_ips(s: &AppState, id: &str) -> ApiResult<Vec<IpAddr>> {
    Ok(s.store.get_profile(id)?.ok_or_else(profile_missing)?.linked_ips)
}

#[derive(Deserialize, Default)]
struct IpBody {
    ip: Option<String>,
}

pub(super) async fn link_ip(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    peer: Peer,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    authorize(&s, &id, bearer(&headers))?;
    // Never accept a user-supplied IP on POST: always bind the observed caller
    // IP so one profile cannot hijack another user's plain-DNS traffic.
    let ip = caller_ip(&s, &headers, peer).ok_or_else(|| bad_request("Could not determine a client address."))?;
    let (store, id_c) = (s.store.clone(), id.clone());
    run_db(move || store.link_ip(&id_c, ip)).await?;
    Ok(Json(json!({ "ip": ip.to_string(), "linked_ips": linked_ips(&s, &id)? })))
}

pub(super) async fn unlink_ip(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    authorize(&s, &id, bearer(&headers))?;
    let body: IpBody = optional_json(&body)?;
    let ip = requested_ip(body.ip, caller_ip(&s, &headers, peer))?;
    let (store, id_c) = (s.store.clone(), id.clone());
    run_db(move || store.unlink_ip(&id_c, ip)).await?;
    Ok(Json(json!({ "linked_ips": linked_ips(&s, &id)? })))
}

pub(super) async fn rotate_link_token(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    authorize(&s, &id, bearer(&headers))?;
    let store = s.store.clone();
    let token = run_db(move || store.rotate_link_token(&id)).await?;
    Ok(Json(json!({ "link_token": token, "link_url": link_url(&s.config, &token) })))
}

#[derive(Default, Deserialize)]
struct MobileOptions {
    device: Option<String>,
    proto: Option<String>,
    exclude_wifi: Option<String>,
}

/// Keep the bearer token and excluded Wi-Fi names out of request URLs.
pub(super) async fn mobileconfig_file(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    authorize(&s, &id, bearer(&headers))?;
    let q: MobileOptions = optional_json(&body)?;
    let protocol = match q.proto.as_deref().unwrap_or("doh") {
        "doh" => MobileConfigProto::Doh,
        "dot" => MobileConfigProto::Dot,
        _ => return Err(bad_request("proto must be doh or dot.")),
    };
    let exclude: Vec<String> = q
        .exclude_wifi
        .iter()
        .flat_map(|list| list.split(','))
        .map(str::trim)
        .filter(|ssid| !ssid.is_empty() && ssid.chars().count() <= MAX_SSID_CHARS)
        .take(MAX_EXCLUDE_WIFI)
        .map(str::to_owned)
        .collect();
    let device = q.device.as_deref().and_then(sanitize_device_label);
    let filename = match &device {
        Some(d) => format!("wdns-{id}-{d}.mobileconfig"),
        None => format!("wdns-{id}.mobileconfig"),
    };
    let xml = mobileconfig::generate(&MobileConfigParams {
        profile_id: &id,
        dns_host: &s.config.dns_host,
        device: device.as_deref(),
        protocol,
        ipv4: s.config.public_ipv4.as_deref(),
        ipv6: s.config.public_ipv6.as_deref(),
        exclude_wifi: &exclude,
    });
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-apple-aspen-config".to_owned()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\"")),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        xml,
    )
        .into_response())
}

/// The bookmarkable refresh link: links the caller's address to the profile that
/// owns the token. Responds to GET (for scripts and bookmarks) and POST.
pub(super) async fn link_by_token(
    State(s): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> ApiResult<Json<Value>> {
    // Block cross-site CSRF image/navigation attacks while keeping curl, routers, and bookmarks working.
    if let Some(site) = header_text(&headers, "sec-fetch-site").map(str::trim) {
        if !site.eq_ignore_ascii_case("none") && !site.eq_ignore_ascii_case("same-origin") {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "Cross-site link request rejected."));
        }
    }
    let caller = caller_ip(&s, &headers, peer);
    if !within(&s.link_limiter, caller) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "Too many link refreshes. Try again later."));
    }
    let ip = caller.ok_or_else(|| bad_request("Could not determine a client address."))?;
    let store = s.store.clone();
    if run_db(move || store.link_ip_by_token(&token, ip)).await?.is_none() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "Unknown link token."));
    }
    Ok(Json(json!({ "linked": true, "ip": ip.to_string() })))
}
