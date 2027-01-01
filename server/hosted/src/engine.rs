//! The DNS filtering engine of the hosted resolver: one question in, one
//! answer out. It applies the same rules as the Mac, iOS and daemon filters
//! (`wdns_core::policy`, `guard`, `filter`), per profile, over a shared index
//! and response cache.
//!
//! The cache is shared by every profile and keyed by question only, so each
//! profile's decision runs before the cache is read, and the CNAME and
//! rebinding review runs on every answer, cached or not.

mod activity;
mod filter;
mod query;
#[cfg(test)]
mod tests;

use activity::{LogSlot, ProfileCounters};
pub use activity::{merge_logs, LogEntry, ProfileStats, MAX_LOG_ENTRIES};
pub use filter::ExplainResult;
use query::Inflight;
pub use query::QueryOutcome;

use crate::cache::{CacheKey, DnsCache};
use crate::custom_lists::CustomListManager;
use crate::lock;
use crate::ratelimit::RateLimiter;
use crate::store::Store;
use crate::upstream::UpstreamClient;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use wdns_core::domain::normalize;
use wdns_core::multi::MultiIndex;
use wdns_core::policy::Verdict;

const PROBE_MAX_ENTRIES: usize = 1024;
const PROBE_TTL: Duration = Duration::from_secs(30);
const PROFILE_RATE_PER_SEC: f64 = 200.0;
const PROFILE_BURST: f64 = 400.0;
const PROFILE_CLIENT_RATE_PER_SEC: f64 = 100.0;
const PROFILE_CLIENT_BURST: f64 = 250.0;
const PROFILE_LIMITER_KEYS: usize = 100_000;
const MAX_UPSTREAM_PER_PROFILE: usize = 32;
const PROFILE_UPSTREAM_WAIT: Duration = Duration::from_secs(2);

/// The TTL of every answer wDNS makes itself, and the cap on an upstream
/// answer whose pass can end (a pause, an allow, an exception).
const SHORT_TTL: u32 = 60;

/// Global aggregate counters (zero PII, zero per-profile or per-IP labels).
#[derive(Clone, Copy, Debug, Default)]
pub struct MetricsSnapshot {
    pub queries: u64,
    pub blocked: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub upstream_errors: u64,
    pub cache_entries: usize,
    pub custom_lists: usize,
    pub profiles: usize,
    pub index_generation: u64,
    pub index_lists: usize,
}

#[derive(Default)]
struct EngineMetrics {
    queries: AtomicU64,
    blocked: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    upstream_errors: AtomicU64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProbeCheck {
    pub connected: bool,
    pub same_profile: bool,
    pub device: Option<String>,
    pub transport: Option<&'static str>,
}

struct ProbeHit {
    profile_id: String,
    device: Option<String>,
    transport: &'static str,
    at: Instant,
}

/// True for 16 lowercase hexadecimal characters.
pub fn is_valid_nonce(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub struct Engine {
    pub(crate) blocked_cidrs: ArcSwap<crate::config::BlockedNetworks>,
    store: Arc<Store>,
    index: ArcSwap<MultiIndex>,
    /// The loaded index's SHA-256, once asked for.
    index_digest: Mutex<Option<(Arc<MultiIndex>, String)>>,
    custom_lists: Arc<CustomListManager>,
    cache: Arc<DnsCache>,
    upstream: Arc<UpstreamClient>,
    exceptions: HashSet<String>,
    probe_suffix: String,
    probes: DashMap<String, ProbeHit>,
    stats: DashMap<String, ProfileCounters>,
    logs: DashMap<String, Mutex<LogSlot>>,
    inflight: DashMap<CacheKey, Arc<Inflight>>,
    upstream_permits: DashMap<String, Arc<Semaphore>>,
    profile_limiter: RateLimiter,
    profile_client_limiter: RateLimiter,
    metrics: EngineMetrics,
}

/// An answer the rules give without asking upstream.
enum Local {
    Blocked,
    NxDomain,
    Address(IpAddr),
}

impl Local {
    fn blocks(&self) -> bool {
        matches!(self, Local::Blocked | Local::NxDomain)
    }
}

/// What the rules decide for a question before any upstream answer.
enum Judged {
    Local {
        kind: Local,
        reason: &'static str,
        lists: Vec<String>,
    },
    /// Ask upstream. `verdict` decides the TTL cap and whether the answer is reviewed.
    Forward(Verdict),
}

/// One decision, as the stats and the log record it.
struct Outcome {
    blocked: bool,
    reason: &'static str,
    lists: Vec<String>,
}

impl Engine {
    pub fn new(
        store: Arc<Store>,
        index: MultiIndex,
        cache: Arc<DnsCache>,
        upstream: Arc<UpstreamClient>,
        exceptions: Vec<String>,
        dns_host: String,
    ) -> Self {
        let host = dns_host.trim_end_matches('.').to_ascii_lowercase();
        let engine = Self {
            store: store.clone(),
            blocked_cidrs: ArcSwap::default(),
            index: ArcSwap::from_pointee(index),
            index_digest: Mutex::new(None),
            custom_lists: Arc::new(CustomListManager::in_memory()),
            cache,
            upstream,
            // A name that doesn't normalize can't match a query, so it's dropped.
            exceptions: exceptions.iter().filter_map(|e| normalize(e).ok()).collect(),
            probe_suffix: format!(".{host}"),
            probes: DashMap::new(),
            stats: DashMap::new(),
            logs: DashMap::new(),
            inflight: DashMap::new(),
            upstream_permits: DashMap::new(),
            profile_limiter: RateLimiter::new(PROFILE_RATE_PER_SEC, PROFILE_BURST, PROFILE_LIMITER_KEYS),
            profile_client_limiter: RateLimiter::new(
                PROFILE_CLIENT_RATE_PER_SEC,
                PROFILE_CLIENT_BURST,
                PROFILE_LIMITER_KEYS,
            ),
            metrics: EngineMetrics::default(),
        };
        if let Ok(saved) = store.all_stats() {
            engine.seed_stats(saved);
        }
        engine
    }

    /// Attaches a custom-list manager (for disk persistence, background refresh, or tests).
    pub fn with_custom_lists(mut self, custom_lists: Arc<CustomListManager>) -> Self {
        self.custom_lists = custom_lists;
        self
    }

    pub fn custom_lists(&self) -> &Arc<CustomListManager> {
        &self.custom_lists
    }

    /// Replaces the index. Lookups already running keep the old one.
    pub fn swap_index(&self, next: MultiIndex) {
        self.index.store(Arc::new(next));
    }

    /// The loaded index, as replicas fetch it.
    pub fn index_bytes(&self) -> Vec<u8> {
        self.index.load().as_bytes().to_vec()
    }

    /// SHA-256 of the loaded index in hex, computed once for each.
    pub fn index_digest(&self) -> String {
        let index = self.index.load_full();
        let mut cached = lock(&self.index_digest);
        if let Some((of, digest)) = &*cached {
            if Arc::ptr_eq(of, &index) {
                return digest.clone();
            }
        }
        let digest: String = Sha256::digest(index.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        *cached = Some((index, digest.clone()));
        digest
    }

    pub fn index_generation(&self) -> u64 {
        self.index.load().generation()
    }

    pub fn index_list_count(&self) -> usize {
        self.index.load().lists().len()
    }

    pub fn index_list_counts(&self) -> HashMap<String, u64> {
        self.index.load().lists().iter().map(|l| (l.id.clone(), l.domains)).collect()
    }

    pub fn has_profile(&self, profile_id: &str) -> bool {
        self.store.get_hot(profile_id).is_some()
    }

    /// Per-profile token bucket across all transports. Unknown profiles pass so
    /// random IDs cannot fill the limiter map before returning UnknownProfile.
    pub fn allow_profile(&self, profile_id: &str) -> bool {
        self.allow_profile_client(profile_id, None)
    }

    /// Enforces both a per-(profile, client IP) bucket (60/s burst 120) so one
    /// caller cannot starve the profile owner, and the per-profile cap (150/s burst 300).
    pub fn allow_profile_client(&self, profile_id: &str, client_ip: Option<IpAddr>) -> bool {
        let Some(hot) = self.store.get_hot(profile_id) else {
            return true;
        };
        if let Some(ip) = client_ip {
            if !self.profile_client_limiter.allow(pair_key(hot.rate_key, ip)) {
                return false;
            }
        }
        self.profile_limiter.allow(hot.rate_key)
    }

    pub fn metrics(&self) -> MetricsSnapshot {
        let index = self.index.load();
        MetricsSnapshot {
            queries: self.metrics.queries.load(Relaxed),
            blocked: self.metrics.blocked.load(Relaxed),
            cache_hits: self.metrics.cache_hits.load(Relaxed),
            cache_misses: self.metrics.cache_misses.load(Relaxed),
            upstream_errors: self.metrics.upstream_errors.load(Relaxed),
            cache_entries: self.cache.len(),
            custom_lists: self.custom_lists.len(),
            profiles: self.store.profile_count_fast(),
            index_generation: index.generation(),
            index_lists: index.lists().len(),
        }
    }

    /// Checks whether a recent nonce probe reached this resolver, and whether it
    /// came through `profile_id`.
    pub fn check_probe(&self, profile_id: &str, nonce: &str) -> ProbeCheck {
        let now = Instant::now();
        let Some(hit) = self.probes.get(nonce) else {
            return ProbeCheck { connected: false, same_profile: false, device: None, transport: None };
        };
        if now.duration_since(hit.at) >= PROBE_TTL {
            drop(hit);
            self.probes.remove(nonce);
            return ProbeCheck { connected: false, same_profile: false, device: None, transport: None };
        }
        if hit.profile_id == profile_id {
            ProbeCheck {
                connected: true,
                same_profile: true,
                device: hit.device.clone(),
                transport: Some(hit.transport),
            }
        } else {
            ProbeCheck { connected: true, same_profile: false, device: None, transport: None }
        }
    }

    fn probe_nonce<'a>(&self, name: &'a str) -> Option<&'a str> {
        let nonce = name.strip_prefix("c-")?.strip_suffix(&self.probe_suffix)?;
        is_valid_nonce(nonce).then_some(nonce)
    }

    fn record_probe(&self, nonce: &str, profile_id: &str, device: Option<&str>, transport: &'static str) {
        let now = Instant::now();
        self.probes.retain(|_, v| now.duration_since(v.at) < PROBE_TTL);
        if !self.probes.contains_key(nonce) && self.probes.len() >= PROBE_MAX_ENTRIES {
            if let Some(oldest) = self.probes.iter().min_by_key(|e| e.value().at).map(|e| e.key().clone()) {
                self.probes.remove(&oldest);
            }
        }
        self.probes.insert(
            nonce.to_owned(),
            ProbeHit {
                profile_id: profile_id.to_owned(),
                device: device.filter(|d| d.parse::<IpAddr>().is_err()).map(str::to_owned),
                transport,
                at: now,
            },
        );
    }
}

fn action(blocked: bool) -> &'static str {
    if blocked {
        "blocked"
    } else {
        "allowed"
    }
}

fn pair_key(profile: IpAddr, client: IpAddr) -> IpAddr {
    let mut h1 = DefaultHasher::new();
    profile.hash(&mut h1);
    client.hash(&mut h1);
    let mut h2 = DefaultHasher::new();
    client.hash(&mut h2);
    profile.hash(&mut h2);
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&h1.finish().to_be_bytes());
    b[8..].copy_from_slice(&h2.finish().to_be_bytes());
    b[0] = 0xfc;
    IpAddr::from(b)
}

fn unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
