//! Per-profile counters and in-memory log entries, including replica merges.

use super::{action, unix_secs, Engine, Outcome};
use crate::lock;
use crate::store::{ProfileConfig, StoreResult};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use wdns_core::dns::Question;

pub const MAX_LOG_ENTRIES: usize = 500;

#[derive(Default)]
pub(super) struct ProfileCounters {
    queries: AtomicU64,
    blocked: AtomicU64,
    pending_queries: AtomicU64,
    pending_blocked: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct ProfileStats {
    pub queries: u64,
    pub blocked: u64,
}

/// One logged query. Kept in memory only, and never holds an IP address.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: u64,
    #[serde(default)]
    pub log_generation: u64,
    pub domain: String,
    pub qtype: String,
    pub device: Option<String>,
    pub action: String,
    pub reason: String,
    pub lists: Vec<String>,
}

#[derive(Default)]
pub(super) struct LogSlot {
    /// Bumped whenever logs are cleared or disabled so in-flight queries that
    /// started before the boundary cannot re-insert stale history.
    epoch: u64,
    /// Monotonic counter bumped on every append, absorb, or clear for exact ETags.
    revision: u64,
    entries: VecDeque<LogEntry>,
}

impl Engine {
    /// Seeds in-memory lifetime totals from SQLite on primary startup without
    /// marking them dirty for re-flush.
    pub fn seed_stats(&self, saved: HashMap<String, (u64, u64)>) {
        for (id, (queries, blocked)) in saved {
            if queries == 0 && blocked == 0 {
                continue;
            }
            let c = self.stats.entry(id).or_default();
            c.queries.fetch_add(queries, Relaxed);
            c.blocked.fetch_add(blocked, Relaxed);
        }
    }

    pub fn stats(&self, profile_id: &str) -> ProfileStats {
        self.stats
            .get(profile_id)
            .map(|c| ProfileStats { queries: c.queries.load(Relaxed), blocked: c.blocked.load(Relaxed) })
            .unwrap_or_default()
    }

    /// Atomically drains unsaved per-profile query/block deltas and persists them to SQLite.
    pub fn flush_stats(&self) -> StoreResult<()> {
        let mut deltas = Vec::new();
        for entry in &self.stats {
            let q = entry.value().pending_queries.swap(0, Relaxed);
            let b = entry.value().pending_blocked.swap(0, Relaxed);
            if q > 0 || b > 0 {
                deltas.push((entry.key().clone(), q, b));
            }
        }
        if deltas.is_empty() {
            return Ok(());
        }
        if let Err(err) = self.store.add_stats(&deltas) {
            for (id, q, b) in deltas {
                let c = self.stats.entry(id).or_default();
                c.pending_queries.fetch_add(q, Relaxed);
                c.pending_blocked.fetch_add(b, Relaxed);
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn reset_stats(&self, profile_id: &str) {
        self.stats.remove(profile_id);
    }

    /// Newest first, filtered to the profile's current log generation.
    pub fn logs(&self, profile_id: &str) -> Vec<LogEntry> {
        self.logs_with_revision(profile_id).0
    }

    /// Captures both the filtered log entries and the monotonic log revision under
    /// one lock so an intervening append can never assign a newer ETag to stale entries.
    pub fn logs_with_revision(&self, profile_id: &str) -> (Vec<LogEntry>, u64) {
        let Some(hot) = self.store.get_hot(profile_id) else { return (Vec::new(), 0) };
        let gen = hot.config.log_generation;
        self.logs
            .get(profile_id)
            .map(|m| {
                let s = lock(&m);
                let entries = s.entries.iter().filter(|e| e.log_generation == gen).cloned().collect();
                (entries, s.revision)
            })
            .unwrap_or_else(|| (Vec::new(), 0))
    }

    /// Monotonic log revision for `profile_id` (0 when no log activity yet).
    pub fn log_revision(&self, profile_id: &str) -> u64 {
        self.logs.get(profile_id).map(|m| lock(&m).revision).unwrap_or(0)
    }

    /// Profiles with a counter or a log here.
    pub fn active_profiles(&self) -> Vec<String> {
        let logged = self.logs.iter().map(|e| e.key().clone());
        self.stats.iter().map(|e| e.key().clone()).chain(logged).collect::<HashSet<_>>().into_iter().collect()
    }

    /// Adds the counters and log of a replica that stopped to this node's.
    pub fn absorb(&self, profile_id: &str, stats: ProfileStats, logs: Vec<LogEntry>) {
        let Some(hot) = self.store.get_hot(profile_id) else { return };
        {
            let counters = self.stats.entry(profile_id.to_owned()).or_default();
            counters.queries.fetch_add(stats.queries, Relaxed);
            counters.blocked.fetch_add(stats.blocked, Relaxed);
            counters.pending_queries.fetch_add(stats.queries, Relaxed);
            counters.pending_blocked.fetch_add(stats.blocked, Relaxed);
        }
        let gen = hot.config.log_generation;
        let fresh: Vec<LogEntry> = logs.into_iter().filter(|e| e.log_generation == gen).collect();
        if hot.config.log_enabled && !fresh.is_empty() {
            let slot = self.logs.entry(profile_id.to_owned()).or_default();
            let mut s = lock(&slot);
            let entries: Vec<LogEntry> =
                std::mem::take(&mut s.entries).into_iter().filter(|e| e.log_generation == gen).collect();
            s.entries = merge_logs(vec![entries, fresh]).into();
            s.revision = s.revision.wrapping_add(1);
        }
    }

    pub(super) fn log_epoch(&self, profile_id: &str) -> u64 {
        self.logs.get(profile_id).map(|m| lock(&m).epoch).unwrap_or(0)
    }

    pub fn clear_logs(&self, profile_id: &str) {
        let slot = self.logs.entry(profile_id.to_owned()).or_default();
        let mut s = lock(&slot);
        s.epoch = s.epoch.wrapping_add(1);
        s.revision = s.revision.wrapping_add(1);
        s.entries.clear();
    }

    /// Forgets a deleted profile's counters, upstream permits, and log.
    pub fn purge_profile_memory(&self, profile_id: &str) {
        self.stats.remove(profile_id);
        self.logs.remove(profile_id);
        self.upstream_permits.remove(profile_id);
    }

    pub(super) fn count(&self, profile_id: &str, blocked: bool) {
        self.metrics.queries.fetch_add(1, Relaxed);
        if blocked {
            self.metrics.blocked.fetch_add(1, Relaxed);
        }
        if let Some(counters) = self.stats.get(profile_id) {
            counters.queries.fetch_add(1, Relaxed);
            counters.pending_queries.fetch_add(1, Relaxed);
            if blocked {
                counters.blocked.fetch_add(1, Relaxed);
                counters.pending_blocked.fetch_add(1, Relaxed);
            }
            return;
        }
        let counters = self.stats.entry(profile_id.to_owned()).or_default();
        counters.queries.fetch_add(1, Relaxed);
        counters.pending_queries.fetch_add(1, Relaxed);
        if blocked {
            counters.blocked.fetch_add(1, Relaxed);
            counters.pending_blocked.fetch_add(1, Relaxed);
        }
    }

    pub(super) fn record(
        &self,
        profile_id: &str,
        config: &ProfileConfig,
        log_epoch: u64,
        device: Option<&str>,
        q: &Question,
        o: Outcome,
    ) {
        self.count(profile_id, o.blocked);
        if !config.log_enabled {
            return;
        }
        let entry = LogEntry {
            ts: unix_secs(),
            log_generation: config.log_generation,
            domain: q.name.clone(),
            qtype: qtype_name(q.qtype),
            // A device label that is an IP address is dropped: the log keeps no addresses.
            device: device.filter(|d| d.parse::<IpAddr>().is_err()).map(str::to_owned),
            action: action(o.blocked).to_owned(),
            reason: o.reason.to_owned(),
            lists: o.lists,
        };
        if !self
            .store
            .get_hot(profile_id)
            .is_some_and(|h| h.config.log_enabled && h.config.log_generation == config.log_generation)
        {
            return;
        }
        let slot = self.logs.entry(profile_id.to_owned()).or_default();
        let mut s = lock(&slot);
        if s.epoch != log_epoch {
            return;
        }
        if !self
            .store
            .get_hot(profile_id)
            .is_some_and(|h| h.config.log_enabled && h.config.log_generation == config.log_generation)
        {
            return;
        }
        s.entries.push_front(entry);
        s.entries.truncate(MAX_LOG_ENTRIES);
        s.revision = s.revision.wrapping_add(1);
    }
}

/// Several nodes' logs as one, newest first.
pub fn merge_logs(logs: Vec<Vec<LogEntry>>) -> Vec<LogEntry> {
    let mut all: Vec<LogEntry> = logs.into_iter().flatten().collect();
    // Stable, so each node's own order survives within a second.
    all.sort_by_key(|e| std::cmp::Reverse(e.ts));
    all.truncate(MAX_LOG_ENTRIES);
    all
}

fn qtype_name(t: u16) -> String {
    let name = match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        _ => return format!("TYPE{t}"),
    };
    name.to_owned()
}
