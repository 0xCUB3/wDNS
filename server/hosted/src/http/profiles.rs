//! Profile creation, validation, updates, suspension and removal.

use super::{
    authorize, bad_request, bearer, caller_ip, header_text, link_url, optional_json, parse_json, profile_missing,
    run_db, within, ApiError, ApiResult, AppState, Peer,
};
use crate::config::{CatalogEntry, Config};
use crate::custom_lists::{custom_list_id, validate_custom_url, CustomListStatus, MAX_CUSTOM_LISTS_PER_PROFILE};
use crate::store::{now_secs, CustomList, ProfileConfig, RewriteRule, StoreError};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use wdns_core::domain::normalize;

const MAX_PAUSE_SECS: u64 = 86_400;
const MAX_PROFILE_NAME_CHARS: usize = 128;
const MAX_PROFILES: usize = 100_000;

fn endpoints(config: &Config, id: &str, link_url: Option<String>) -> Value {
    json!({
        "doh": format!("https://{}/{id}", config.dns_host),
        "dot": format!("{id}.{}", config.dns_host),
        "ipv4": config.public_ipv4,
        "ipv6": config.public_ipv6,
        "link_url": link_url,
    })
}

/// Normalizes each domain once. Duplicates collapse, and the ones that don't
/// normalize are reported in `invalid`.
fn clean_domains(domains: Vec<String>, invalid: &mut Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in domains {
        match normalize(&raw) {
            Ok(domain) => {
                if seen.insert(domain.clone()) {
                    out.push(domain);
                }
            }
            Err(_) => invalid.push(raw),
        }
    }
    out
}

/// Keeps the rewrites whose name and address both parse. The rest are reported by name.
fn clean_rewrites(rules: Vec<RewriteRule>, invalid: &mut Vec<String>) -> Vec<RewriteRule> {
    rules
        .into_iter()
        .filter_map(|rule| {
            let name = normalize(&rule.name).ok();
            let address = rule.address.parse::<IpAddr>().ok();
            match (name, address) {
                (Some(name), Some(address)) => Some(RewriteRule { name, address: address.to_string() }),
                _ => {
                    invalid.push(rule.name);
                    None
                }
            }
        })
        .collect()
}

#[derive(Deserialize, Default)]
struct CreateBody {
    name: Option<String>,
    invite_code: Option<String>,
}

pub(super) async fn create_profile(
    State(s): State<Arc<AppState>>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if !within(&s.create_limiter, caller_ip(&s, &headers, peer)) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "Too many profiles created. Try again later."));
    }
    if s.store.profile_count_fast() >= MAX_PROFILES {
        return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Profile capacity reached. Try again later."));
    }
    let body: CreateBody = optional_json(&body)?;
    if let Some(required) = &s.config.invite_code {
        let valid = body.invite_code.as_deref().is_some_and(|v| required.matches(v))
            | header_text(&headers, "x-invite-code").is_some_and(|v| required.matches(v));
        if !valid {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "Enter a valid invite code to create a profile."));
        }
    }
    let name = body.name.unwrap_or_default();
    let name = name.trim().to_owned();
    if name.chars().count() > MAX_PROFILE_NAME_CHARS {
        return Err(bad_request(format!("Profile name must be at most {MAX_PROFILE_NAME_CHARS} characters.")));
    }
    let store = s.store.clone();
    let created = run_db(move || store.create_profile(&name)).await?;
    let link = link_url(&s.config, &created.link_token);
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": created.id,
            "admin_token": created.admin_token,
            "link_token": created.link_token,
            "config": created.config,
            "endpoints": endpoints(&s.config, &created.id, Some(link)),
        })),
    ))
}

#[derive(Deserialize)]
struct Suspension {
    suspended: bool,
}

pub(super) async fn suspend(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let secret = s.config.admin_token.as_ref().ok_or_else(profile_missing)?;
    if !bearer(&headers).is_some_and(|token| secret.matches(token)) {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "Unauthorized."));
    }
    let Suspension { suspended } = parse_json(&body)?;
    let store = s.store.clone();
    run_db(move || {
        store.mutate_config(&id, |current| -> Result<_, StoreError> {
            let mut next = current.clone();
            next.suspended = suspended;
            Ok((next, ()))
        })
    })
    .await?;
    Ok(Json(json!({ "suspended": suspended })))
}

fn custom_list_statuses(s: &AppState, lists: &[CustomList]) -> HashMap<String, CustomListStatus> {
    let mut out = HashMap::with_capacity(lists.len());
    for cl in lists {
        if let Some(status) = s.engine.custom_lists().status(&cl.id) {
            out.insert(cl.id.clone(), status);
        }
    }
    out
}

fn gc_custom_lists(s: &AppState) {
    let referenced: HashSet<String> = s.store.all_custom_lists().into_iter().map(|c| c.id).collect();
    s.engine.custom_lists().gc(&referenced);
}

fn clean_custom_lists(lists: Vec<CustomList>) -> ApiResult<Vec<CustomList>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(lists.len());
    for item in lists {
        let (canonical, _) = validate_custom_url(&item.url).map_err(bad_request)?;
        let id = custom_list_id(&canonical);
        if seen.insert(id.clone()) {
            out.push(CustomList { id, url: canonical });
        }
    }
    if out.len() > MAX_CUSTOM_LISTS_PER_PROFILE {
        return Err(bad_request(format!(
            "At most {MAX_CUSTOM_LISTS_PER_PROFILE} custom filter lists are allowed per profile."
        )));
    }
    Ok(out)
}

pub(super) async fn get_profile(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    peer: Peer,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    authorize(&s, &id, bearer(&headers))?;
    let record = s.store.get_profile(&id)?.ok_or_else(profile_missing)?;
    let statuses = custom_list_statuses(&s, &record.config.custom_lists);
    let mut stats = s.engine.stats(&id);
    for node_stats in s.cluster.stats(&id).await {
        stats.queries += node_stats.queries;
        stats.blocked += node_stats.blocked;
    }
    Ok(Json(json!({
        "id": record.id,
        "config": record.config,
        "custom_list_statuses": statuses,
        "paused_until": record.config.paused_until,
        "linked_ips": record.linked_ips,
        "stats": {
            "queries": stats.queries,
            "blocked": stats.blocked,
            "since": record.stats_since,
        },
        "endpoints": endpoints(&s.config, &id, None),
        "client_ip": caller_ip(&s, &headers, peer),
    })))
}

/// Partial update. The stored config is merged with the fields the body names,
/// then cleaned: bad domains and rewrites are dropped and reported, unknown
/// lists are ignored, custom list URLs are validated and fetched, and the pause
/// is capped.
pub(super) fn apply_patch(
    current: &ProfileConfig,
    patch: &Map<String, Value>,
    catalog: &[CatalogEntry],
) -> ApiResult<(ProfileConfig, Vec<String>)> {
    let mut merged = serde_json::to_value(current)?;
    if let Value::Object(fields) = &mut merged {
        for (key, value) in patch {
            if matches!(key.as_str(), "suspended" | "log_generation" | "log_cleared_at") {
                continue;
            }
            if let Some(slot) = fields.get_mut(key) {
                *slot = value.clone();
            }
        }
    }
    let mut next: ProfileConfig = serde_json::from_value(merged).map_err(|e| bad_request(e.to_string()))?;
    // Server-owned log clear markers can never be reset by a client PATCH.
    next.log_generation = current.log_generation;
    next.log_cleared_at = current.log_cleared_at;
    next.name = next.name.trim().to_owned();
    if next.name.chars().count() > MAX_PROFILE_NAME_CHARS {
        return Err(bad_request(format!("Profile name must be at most {MAX_PROFILE_NAME_CHARS} characters.")));
    }

    const MAX_CUSTOM_DOMAINS: usize = 2000;
    const MAX_REWRITES: usize = 500;
    let mut invalid = Vec::new();
    next.blocked = clean_domains(std::mem::take(&mut next.blocked), &mut invalid);
    next.allowed = clean_domains(std::mem::take(&mut next.allowed), &mut invalid);
    next.rewrites = clean_rewrites(std::mem::take(&mut next.rewrites), &mut invalid);
    if next.blocked.len() > MAX_CUSTOM_DOMAINS
        || next.allowed.len() > MAX_CUSTOM_DOMAINS
        || next.rewrites.len() > MAX_REWRITES
    {
        return Err(bad_request("Too many custom rules on one profile."));
    }
    let mut seen_lists = HashSet::new();
    next.selected_lists
        .retain(|list_id| catalog.iter().any(|list| &list.id == list_id) && seen_lists.insert(list_id.clone()));
    Ok((next, invalid))
}

pub(super) async fn patch_profile(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    authorize(&s, &id, bearer(&headers))?;
    let ip = caller_ip(&s, &headers, peer);
    if !within(&s.patch_limiter, ip) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "Too many profile updates. Try again later."));
    }
    let patch: Map<String, Value> = optional_json(&body)?;
    let custom_lists_patched = patch.contains_key("custom_lists");
    let preview_current = s.store.get_config(&id).ok_or_else(profile_missing)?;
    let (mut preview_next, _) = apply_patch(&preview_current, &patch, &s.catalog)?;

    let cleaned_custom = if custom_lists_patched {
        let cleaned = clean_custom_lists(std::mem::take(&mut preview_next.custom_lists))?;
        for cl in &cleaned {
            if s.engine.custom_lists().get_index(&cl.id).is_none() {
                if !within(&s.custom_list_limiter, ip) {
                    return Err(ApiError::new(
                        StatusCode::TOO_MANY_REQUESTS,
                        "Too many custom list fetches. Try again later.",
                    ));
                }
                s.engine
                    .custom_lists()
                    .ensure_loaded(&cl.id, &cl.url)
                    .await
                    .map_err(|e| bad_request(format!("Could not load {}: {e}", cl.url)))?;
            }
        }
        Some(cleaned)
    } else {
        None
    };

    let (store, catalog, id_c) = (s.store.clone(), s.catalog.clone(), id.clone());
    let (current, next, invalid) = run_db(move || {
        store.mutate_config(&id_c, |cur| -> Result<(ProfileConfig, Vec<String>), ApiError> {
            let (mut next, invalid) = apply_patch(cur, &patch, &catalog)?;
            if let Some(cleaned) = cleaned_custom {
                next.custom_lists = cleaned;
            }
            next.paused_until = next.paused_until.min(now_secs() + MAX_PAUSE_SECS);
            if cur.log_enabled && !next.log_enabled {
                next.log_generation = cur.log_generation.saturating_add(1);
                next.log_cleared_at = now_secs();
            }
            Ok((next, invalid))
        })
    })
    .await?;
    if current.log_enabled && !next.log_enabled {
        s.engine.clear_logs(&id);
        s.cluster.clear_logs(&id).await;
    }
    if custom_lists_patched && current.custom_lists.len() > next.custom_lists.len() {
        gc_custom_lists(&s);
    }
    let statuses = custom_list_statuses(&s, &next.custom_lists);
    Ok(Json(json!({
        "id": id,
        "config": next,
        "custom_list_statuses": statuses,
        "invalid_domains": invalid,
    })))
}

pub(super) async fn delete_profile(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    authorize(&s, &id, bearer(&headers))?;
    let (store, id_c) = (s.store.clone(), id.clone());
    if !run_db(move || store.delete_profile(&id_c)).await? {
        return Err(profile_missing());
    }
    s.engine.purge_profile_memory(&id);
    gc_custom_lists(&s);
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Deserialize)]
struct PauseBody {
    seconds: u64,
}

pub(super) async fn pause(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    authorize(&s, &id, bearer(&headers))?;
    let PauseBody { seconds } = parse_json(&body)?;
    let paused_until = if seconds == 0 { 0 } else { now_secs() + seconds.min(MAX_PAUSE_SECS) };
    let store = s.store.clone();
    run_db(move || {
        store.mutate_config(&id, |cur| -> Result<(ProfileConfig, ()), ApiError> {
            let mut next = cur.clone();
            next.paused_until = paused_until;
            Ok((next, ()))
        })
    })
    .await?;
    Ok(Json(json!({ "paused_until": paused_until })))
}
