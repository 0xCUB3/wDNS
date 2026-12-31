//! More than one wdns-hosted, when `server/deploy/autoscale.py` has added some.
//!
//! The primary owns SQLite and the portal. A replica (`WDNS_PRIMARY`) answers
//! DNS only, from memory: every two seconds it asks the primary for what
//! changed in the profiles and linked addresses, and fetches the list index
//! and compiled custom lists when they differ from its own. The portal asks
//! the replicas for what only they know: a profile's counters and log, and
//! whether a connection-check probe reached them.
//!
//! All of it runs on its own listener (`WDNS_CLUSTER_ADDR`), bound to the
//! private network and never proxied, with a shared secret. Without that
//! address nothing here runs.

use crate::custom_lists::{read_http_response, CustomListStatus, HttpOutcome};
use crate::engine::{LogEntry, ProbeCheck, ProfileStats};
use crate::http::AppState;
use crate::store::{now_secs, Delta, Link};
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::warn;
use wdns_core::multi::{write_atomically, MultiIndex};

/// How often a replica asks for changes: how long a portal edit takes to reach it.
const SYNC_INTERVAL: Duration = Duration::from_secs(2);
const SYNC_TIMEOUT: Duration = Duration::from_secs(60);
/// A replica the primary hasn't heard from for this long isn't asked anything.
const NODE_TTL: Duration = Duration::from_secs(30);
/// The portal waits this long for a replica before it answers without it.
const ASK_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_STATE_BYTES: usize = 512 * 1024 * 1024;
const MAX_REPLY_BYTES: usize = 4 * 1024 * 1024;
/// Every counter and log a replica hands over when it stops.
const MAX_GOODBYE_BYTES: usize = 64 * 1024 * 1024;
const MIN_SECRET_LEN: usize = 32;
const NODE_HEADER: &str = "x-wdns-node";

#[derive(Default)]
pub struct Cluster {
    secret: String,
    /// The primary's cluster address, on a replica.
    primary: Option<String>,
    /// This replica's own cluster address, as the primary reaches it.
    node: Option<SocketAddr>,
    /// Replicas by address, with the time each last asked for changes.
    replicas: DashMap<SocketAddr, Instant>,
    /// When this replica last had everything the primary has. 0 is never.
    synced_at: AtomicU64,
}

impl Cluster {
    pub fn new(secret: String, primary: Option<String>, node: Option<SocketAddr>) -> Result<Self, String> {
        let secret = secret.trim().to_owned();
        if secret.len() < MIN_SECRET_LEN {
            return Err(format!("the cluster secret must have at least {MIN_SECRET_LEN} characters"));
        }
        Ok(Self { secret, primary, node, ..Self::default() })
    }

    pub fn is_replica(&self) -> bool {
        self.primary.is_some()
    }

    /// Seconds since this replica last had everything the primary has.
    pub fn sync_age(&self) -> Option<u64> {
        match self.synced_at.load(Relaxed) {
            0 => None,
            at => Some(now_secs().saturating_sub(at)),
        }
    }

    fn accepts(&self, headers: &HeaderMap) -> bool {
        let given = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        // Hashes have one length, so the comparison takes the same time for any guess.
        !self.secret.is_empty()
            && given.is_some_and(|g| {
                let (a, b) = (Sha256::digest(g.as_bytes()), Sha256::digest(self.secret.as_bytes()));
                a.iter().zip(b.iter()).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
            })
    }

    fn live_replicas(&self) -> Vec<SocketAddr> {
        self.replicas.retain(|_, seen| seen.elapsed() < NODE_TTL);
        self.replicas.iter().map(|e| *e.key()).collect()
    }

    async fn call(&self, addr: &str, method: &str, path: &str, body: &[u8], max: usize) -> Result<Vec<u8>, String> {
        let mut stream = TcpStream::connect(addr).await.map_err(|e| format!("{addr}: {e}"))?;
        let node = self.node.map(|n| format!("{NODE_HEADER}: {n}\r\n")).unwrap_or_default();
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\n{node}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.secret,
            body.len()
        );
        stream.write_all(head.as_bytes()).await.map_err(|e| format!("{addr}: {e}"))?;
        stream.write_all(body).await.map_err(|e| format!("{addr}: {e}"))?;
        match read_http_response(&mut stream, max).await? {
            HttpOutcome::Body { bytes, .. } => Ok(bytes),
            HttpOutcome::Redirect(_) => Err(format!("{addr}: unexpected redirect")),
        }
    }

    /// Asks every live replica at once. One that doesn't answer in time is left out.
    async fn ask_all(&self, method: &'static str, path: String) -> Vec<Vec<u8>> {
        let calls = self.live_replicas().into_iter().map(|addr| {
            let path = path.clone();
            async move {
                let addr = addr.to_string();
                timeout(ASK_TIMEOUT, self.call(&addr, method, &path, &[], MAX_REPLY_BYTES)).await.ok()?.ok()
            }
        });
        let mut out = Vec::new();
        for reply in join_all(calls).await {
            out.extend(reply);
        }
        out
    }

    /// One profile's counters and log on every replica.
    pub async fn activity(&self, profile_id: &str) -> Vec<Activity> {
        let replies = self.ask_all("GET", format!("/cluster/profile/{profile_id}")).await;
        replies.iter().filter_map(|b| serde_json::from_slice(b).ok()).collect()
    }

    /// One profile's counters only (omits log entries) on every replica.
    pub async fn stats(&self, profile_id: &str) -> Vec<ProfileStats> {
        let replies = self.ask_all("GET", format!("/cluster/profile/{profile_id}?logs=false")).await;
        replies.iter().filter_map(|b| serde_json::from_slice::<Activity>(b).ok().map(|a| a.stats)).collect()
    }

    /// One profile's per-replica (boot_id, monotonic log revision) pairs (omits log entries).
    pub async fn log_revisions(&self, profile_id: &str) -> Vec<(u64, u64)> {
        let replies = self.ask_all("GET", format!("/cluster/profile/{profile_id}?logs=false")).await;
        let mut revs: Vec<(u64, u64)> = replies
            .iter()
            .filter_map(|b| serde_json::from_slice::<Activity>(b).ok().map(|a| (a.boot_id, a.log_revision)))
            .collect();
        revs.sort_unstable();
        revs
    }

    pub async fn clear_logs(&self, profile_id: &str) {
        self.ask_all("DELETE", format!("/cluster/profile/{profile_id}/logs")).await;
    }

    pub async fn reset_stats(&self, profile_id: &str) {
        self.ask_all("POST", format!("/cluster/profile/{profile_id}/reset-stats")).await;
    }

    /// Whether a probe reached any replica.
    pub async fn check_probe(&self, profile_id: &str, nonce: &str) -> Option<ProbeCheck> {
        let replies = self.ask_all("GET", format!("/cluster/probe/{profile_id}/{nonce}")).await;
        replies
            .iter()
            .filter_map(|b| serde_json::from_slice::<ProbeReply>(b).ok())
            .find(|r| r.connected)
            .map(ProbeReply::into_check)
    }
}

/// Runs the futures together. (The `futures` crate isn't a dependency.)
async fn join_all<F: std::future::Future>(futures: impl Iterator<Item = F>) -> Vec<F::Output> {
    let mut futures: Vec<_> = futures.map(|f| (Box::pin(f), None)).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (future, output) in &mut futures {
            if output.is_none() {
                match future.as_mut().poll(cx) {
                    std::task::Poll::Ready(value) => *output = Some(value),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending { std::task::Poll::Pending } else { std::task::Poll::Ready(()) }
    })
    .await;
    futures.into_iter().filter_map(|(_, output)| output).collect()
}

/// What a replica knows about one profile.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Activity {
    pub stats: ProfileStats,
    pub logs: Vec<LogEntry>,
    #[serde(default)]
    pub boot_id: u64,
    #[serde(default)]
    pub log_revision: u64,
}

#[derive(Deserialize)]
struct ProbeReply {
    connected: bool,
    same_profile: bool,
    device: Option<String>,
    transport: Option<String>,
}

impl ProbeReply {
    fn into_check(self) -> ProbeCheck {
        let transport = self.transport.and_then(|t| ["DoH", "DoT", "UDP", "TCP"].into_iter().find(|known| *known == t));
        ProbeCheck { connected: self.connected, same_profile: self.same_profile, device: self.device, transport }
    }
}

/// Everything a replica needs, or only what changed since `epoch` and `seq`.
#[derive(Serialize, Deserialize)]
struct SyncState {
    delta: Delta,
    /// Configuration is immutable until restart, which forces a full sync.
    #[serde(default)]
    blocked_cidrs: Option<crate::config::BlockedNetworks>,
    /// SHA-256 of the list index.
    index: String,
    /// Changes when any custom list does.
    lists_version: String,
    /// The custom lists, unless the replica named this `lists_version`.
    lists: Option<Vec<CustomListStatus>>,
}

#[derive(Deserialize)]
struct SyncQuery {
    #[serde(default)]
    epoch: u64,
    #[serde(default)]
    seq: u64,
    #[serde(default)]
    lists: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------- the listener ----------

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/cluster/state", get(sync_state))
        .route("/cluster/seen", post(report_seen))
        .route("/cluster/index", get(index_bytes))
        .route("/cluster/list/{id}", get(list_bytes))
        .route("/cluster/profile/{id}", get(activity))
        .route("/cluster/profile/{id}/logs", delete(clear_logs))
        .route("/cluster/profile/{id}/reset-stats", post(reset_stats))
        .route("/cluster/probe/{id}/{nonce}", get(probe))
        .route("/cluster/goodbye", post(goodbye).layer(axum::extract::DefaultBodyLimit::max(MAX_GOODBYE_BYTES)))
        .layer(middleware::from_fn_with_state(state.clone(), require_secret))
        // The health check of autoscale.py, which reveals nothing.
        .route("/ready", get(crate::http::ready))
        .with_state(state)
}

async fn require_secret(State(s): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    if s.cluster.accepts(request.headers()) {
        next.run(request).await
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

fn node_of(headers: &HeaderMap) -> Option<SocketAddr> {
    headers.get(NODE_HEADER)?.to_str().ok()?.parse().ok()
}

/// No query names or device labels. Only addresses the primary already linked.
async fn report_seen(State(s): State<Arc<AppState>>, Json(updates): Json<Vec<(IpAddr, Link)>>) -> Response {
    if s.cluster.is_replica() {
        return StatusCode::NOT_FOUND.into_response();
    }
    s.store.merge_activity(updates);
    Json(true).into_response()
}

/// Run separately from profile sync so a slow or older primary cannot stall DNS updates.
pub async fn maintain_links(s: &AppState) -> Result<(), String> {
    let store = s.store.clone();
    let Some(primary) = &s.cluster.primary else {
        let engine = s.engine.clone();
        return tokio::task::spawn_blocking(move || {
            let link_res = store.flush_links();
            let stats_res = engine.flush_stats();
            link_res.and(stats_res)
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string());
    };
    let updates = tokio::task::spawn_blocking(move || store.pending_activity()).await.map_err(|e| e.to_string())?;
    for batch in updates.chunks(4096) {
        let body = serde_json::to_vec(batch).map_err(|e| e.to_string())?;
        timeout(ASK_TIMEOUT, s.cluster.call(primary, "POST", "/cluster/seen", &body, MAX_REPLY_BYTES))
            .await.map_err(|_| "link refresh timed out".to_owned())??;
        s.store.mark_saved(batch);
    }
    Ok(())
}

async fn sync_state(State(s): State<Arc<AppState>>, headers: HeaderMap, Query(q): Query<SyncQuery>) -> Response {
    if s.cluster.is_replica() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(node) = node_of(&headers) {
        s.cluster.replicas.insert(node, Instant::now());
    }
    // A full copy takes a while to encode and hash.
    let reply = tokio::task::spawn_blocking(move || {
        let mut lists = s.engine.custom_lists().statuses();
        lists.sort_by(|a, b| a.id.cmp(&b.id));
        // Hash content identity rather than refresh timestamps so unchanged custom lists
        // never force replicas to re-download compiled indexes.
        let version_input: Vec<(&str, u64, &str)> = lists
            .iter()
            .map(|l| (l.id.as_str(), l.domains, l.content_hash.as_str()))
            .collect();
        let lists_version = hex(&Sha256::digest(serde_json::to_vec(&version_input).unwrap_or_default()));
        let delta = s.store.changes_since(q.epoch, q.seq);
        let state = SyncState {
            blocked_cidrs: delta.full.then(|| s.config.blocked_cidrs.clone()),
            delta,
            index: s.engine.index_digest(),
            lists: (lists_version != q.lists).then_some(lists),
            lists_version,
        };
        serde_json::to_vec(&state)
    })
    .await;
    match reply {
        Ok(Ok(body)) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn index_bytes(State(s): State<Arc<AppState>>) -> Vec<u8> {
    s.engine.index_bytes()
}

async fn list_bytes(State(s): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    match s.engine.custom_lists().get_index(&id) {
        Some(index) => index.as_bytes().to_vec().into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[derive(Deserialize)]
struct ActivityQuery {
    #[serde(default = "default_true")]
    logs: bool,
}

fn default_true() -> bool {
    true
}

async fn activity(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<ActivityQuery>,
) -> Json<Activity> {
    let (logs, log_revision) = if q.logs {
        s.engine.logs_with_revision(&id)
    } else {
        (Vec::new(), s.engine.log_revision(&id))
    };
    Json(Activity {
        stats: s.engine.stats(&id),
        logs,
        boot_id: process_boot_id(),
        log_revision,
    })
}

pub fn process_boot_id() -> u64 {
    static BOOT_ID: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *BOOT_ID.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64)
    })
}

async fn clear_logs(State(s): State<Arc<AppState>>, Path(id): Path<String>) -> Json<bool> {
    s.engine.clear_logs(&id);
    Json(true)
}

async fn reset_stats(State(s): State<Arc<AppState>>, Path(id): Path<String>) -> Json<bool> {
    s.engine.reset_stats(&id);
    Json(true)
}

async fn probe(State(s): State<Arc<AppState>>, Path((id, nonce)): Path<(String, String)>) -> Json<ProbeCheck> {
    Json(s.engine.check_probe(&id, &nonce))
}

/// A replica that stops hands over its counters and logs, so the portal's numbers don't drop.
async fn goodbye(State(s): State<Arc<AppState>>, headers: HeaderMap, Json(all): Json<HashMap<String, Activity>>) -> Json<bool> {
    if let Some(node) = node_of(&headers) {
        s.cluster.replicas.remove(&node);
    }
    for (id, activity) in all {
        s.engine.absorb(&id, activity.stats, activity.logs);
    }
    Json(true)
}

// ---------- a replica ----------

/// Where a replica is in the primary's changes.
#[derive(Default)]
struct Position {
    epoch: u64,
    seq: u64,
    lists: String,
}

/// Follows the primary until the process ends.
pub async fn follow_primary(state: Arc<AppState>) {
    let Some(primary) = state.cluster.primary.clone() else { return };
    let mut position = Position::default();
    let mut failing = false;
    loop {
        match timeout(SYNC_TIMEOUT, sync_once(&state, &primary, &mut position)).await.unwrap_or_else(|_| Err("timed out".into())) {
            Ok(()) => {
                state.cluster.synced_at.store(now_secs(), Relaxed);
                failing = false;
            }
            Err(e) => {
                if !failing {
                    warn!("not in sync with the primary; answering from the last copy: {e}");
                }
                failing = true;
            }
        }
        tokio::time::sleep(SYNC_INTERVAL).await;
    }
}

async fn sync_once(state: &Arc<AppState>, primary: &str, at: &mut Position) -> Result<(), String> {
    let (cluster, engine, store) = (&state.cluster, &state.engine, &state.store);
    let path = format!("/cluster/state?epoch={}&seq={}&lists={}", at.epoch, at.seq, at.lists);
    let body = cluster.call(primary, "GET", &path, &[], MAX_STATE_BYTES).await?;
    let sync: SyncState = tokio::task::spawn_blocking(move || serde_json::from_slice(&body))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;

    if let Some(blocked) = sync.blocked_cidrs {
        engine.blocked_cidrs.store(Arc::new(blocked.including(&state.config.blocked_cidrs)));
    }

    // Lists come before the profiles that use them.
    let mut lists_error = None;
    if let Some(lists) = &sync.lists {
        for status in lists {
            if engine.custom_lists().has_version(status) {
                engine.custom_lists().set_status(status);
                continue;
            }
            let loaded = match cluster.call(primary, "GET", &format!("/cluster/list/{}", status.id), &[], MAX_STATE_BYTES).await {
                Ok(bytes) => {
                    let (lists, status) = (engine.custom_lists().clone(), status.clone());
                    tokio::task::spawn_blocking(move || lists.install(status, bytes)).await.map_err(|e| e.to_string())?
                }
                Err(e) => Err(e),
            };
            if let Err(e) = loaded {
                lists_error = Some(format!("custom list {}: {e}", status.id));
            }
        }
    }
    if let Some(e) = lists_error {
        // Hold back profile deltas until required custom lists are installed so
        // this replica never serves weaker filtering than the primary.
        return Err(e);
    }
    if sync.index != engine.index_digest() {
        let bytes = cluster.call(primary, "GET", "/cluster/index", &[], MAX_STATE_BYTES).await?;
        // The primary may have loaded a newer one since; the next round compares again.
        let path = state.config.index_path.clone();
        let index = tokio::task::spawn_blocking(move || {
            MultiIndex::from_bytes(bytes.clone())?;
            write_atomically(&path, &bytes).map_err(|e| e.to_string())?;
            MultiIndex::open(&path)
        })
        .await
        .map_err(|e| e.to_string())??;
        engine.swap_index(index);
    }

    (at.epoch, at.seq) = (sync.delta.epoch, sync.delta.seq);
    let applied = store.apply(sync.delta);
    for id in applied.removed {
        engine.purge_profile_memory(&id);
    }
    for id in applied.log_disabled {
        engine.clear_logs(&id);
    }
    if let Some(lists) = sync.lists {
        engine.custom_lists().gc(&lists.into_iter().map(|l| l.id).collect::<HashSet<_>>());
    }
    at.lists = sync.lists_version;
    Ok(())
}

/// Hands this replica's counters and logs to the primary before it exits.
pub async fn say_goodbye(state: &AppState) {
    let Some(primary) = &state.cluster.primary else { return };
    let all: HashMap<String, Activity> = state
        .engine
        .active_profiles()
        .into_iter()
        .map(|id| {
            let activity = Activity {
                stats: state.engine.stats(&id),
                logs: state.engine.logs(&id),
                boot_id: process_boot_id(),
                log_revision: state.engine.log_revision(&id),
            };
            (id, activity)
        })
        .collect();
    let body = serde_json::to_vec(&all).unwrap_or_default();
    let call = state.cluster.call(primary, "POST", "/cluster/goodbye", &body, MAX_REPLY_BYTES);
    if !matches!(timeout(Duration::from_secs(5), call).await, Ok(Ok(_))) {
        warn!("the primary did not take this replica's counters");
    }
}
