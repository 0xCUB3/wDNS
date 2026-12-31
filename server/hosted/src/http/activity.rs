//! Query logs, domain explanations and connection checks across resolver nodes.

use super::{authorize, bad_request, bearer, profile_missing, run_db, ApiError, ApiResult, AppState};
use crate::engine::{is_valid_nonce, merge_logs, ExplainResult, ProbeCheck};
use crate::store::{now_secs, ProfileConfig};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

fn logs_etag(gen: u64, enabled: bool, local_rev: u64, mut replica_revs: Vec<(u64, u64)>) -> String {
    let boot = crate::cluster::process_boot_id();
    replica_revs.sort_unstable();
    let mut tag = format!("\"{boot:x}-{gen:x}-{}-{local_rev:x}", u8::from(enabled));
    for (rboot, rrev) in replica_revs {
        tag.push('-');
        tag.push_str(&format!("{rboot:x}:{rrev:x}"));
    }
    tag.push('"');
    tag
}

pub(super) async fn get_logs(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    authorize(&s, &id, bearer(&headers))?;
    let config = s.store.get_config(&id).ok_or_else(profile_missing)?;
    let enabled = config.log_enabled;
    let gen = config.log_generation;
    let if_none_match = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok());
    if !enabled {
        let etag = logs_etag(gen, false, 0, Vec::new());
        if if_none_match == Some(etag.as_str()) {
            return Ok((
                StatusCode::NOT_MODIFIED,
                [(header::ETAG, etag), (header::CACHE_CONTROL, "no-cache".to_owned())],
            )
                .into_response());
        }
        return Ok((
            [(header::ETAG, etag), (header::CACHE_CONTROL, "no-cache".to_owned())],
            Json(json!({ "enabled": false, "entries": Vec::<crate::engine::LogEntry>::new() })),
        )
            .into_response());
    }
    // Check lightweight per-node (boot_id, monotonic revision) before fetching up to 500 entries per replica.
    if let Some(inm) = if_none_match {
        let local_rev = s.engine.log_revision(&id);
        let replica_revs = s.cluster.log_revisions(&id).await;
        let etag = logs_etag(gen, true, local_rev, replica_revs);
        if inm == etag {
            return Ok((
                StatusCode::NOT_MODIFIED,
                [(header::ETAG, etag), (header::CACHE_CONTROL, "no-cache".to_owned())],
            )
                .into_response());
        }
    }
    let (local_logs, local_rev) = s.engine.logs_with_revision(&id);
    let mut logs = vec![local_logs];
    let replica_nodes = s.cluster.activity(&id).await;
    let replica_revs: Vec<(u64, u64)> = replica_nodes.iter().map(|n| (n.boot_id, n.log_revision)).collect();
    logs.extend(replica_nodes.into_iter().map(|node| node.logs));
    let mut entries = merge_logs(logs);
    entries.retain(|entry| entry.log_generation == gen);
    let etag = logs_etag(gen, true, local_rev, replica_revs);
    Ok((
        [(header::ETAG, etag), (header::CACHE_CONTROL, "no-cache".to_owned())],
        Json(json!({ "enabled": true, "entries": entries })),
    )
        .into_response())
}

pub(super) async fn clear_logs(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    authorize(&s, &id, bearer(&headers))?;
    let (store, id_c) = (s.store.clone(), id.clone());
    run_db(move || {
        store.mutate_config(&id_c, |cur| -> Result<(ProfileConfig, ()), ApiError> {
            let mut next = cur.clone();
            next.log_generation = cur.log_generation.saturating_add(1);
            next.log_cleared_at = now_secs();
            Ok((next, ()))
        })
    })
    .await?;
    s.engine.clear_logs(&id);
    s.cluster.clear_logs(&id).await;
    Ok(Json(json!({ "cleared": true })))
}

pub(super) async fn reset_stats(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    authorize(&s, &id, bearer(&headers))?;
    let (store, id_c) = (s.store.clone(), id.clone());
    let since = run_db(move || store.reset_stats(&id_c)).await?;
    s.engine.reset_stats(&id);
    s.cluster.reset_stats(&id).await;
    Ok(Json(json!({ "reset": true, "since": since })))
}

#[derive(Deserialize)]
pub(super) struct ExplainQuery {
    #[serde(default)]
    domain: String,
}

pub(super) async fn explain(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<ExplainQuery>,
) -> ApiResult<Json<ExplainResult>> {
    authorize(&s, &id, bearer(&headers))?;
    s.engine.explain(&id, &q.domain).map(Json).map_err(bad_request)
}

#[derive(Deserialize)]
pub(super) struct CheckQuery {
    #[serde(default)]
    nonce: String,
}

pub(super) async fn check_connection(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<CheckQuery>,
) -> ApiResult<Json<ProbeCheck>> {
    authorize(&s, &id, bearer(&headers))?;
    if !is_valid_nonce(&q.nonce) {
        return Err(bad_request("nonce must be 16 lowercase hex characters."));
    }
    let mut check = s.engine.check_probe(&id, &q.nonce);
    if !check.connected {
        if let Some(elsewhere) = s.cluster.check_probe(&id, &q.nonce).await {
            check = elsewhere;
        }
    }
    Ok(Json(check))
}
