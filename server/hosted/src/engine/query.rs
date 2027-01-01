//! Process DNS questions and share concurrent cache misses across clients.

use super::filter::pass_reason;
use super::{unix_secs, Engine, Judged, Local, Outcome, MAX_UPSTREAM_PER_PROFILE, PROFILE_UPSTREAM_WAIT, SHORT_TTL};
use crate::cache::{is_cacheable_query, without_client_subnet, CacheKey};
use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, OnceLock};
use tokio::sync::{Notify, Semaphore};
use wdns_core::{dns, policy};

/// `Response` is empty when no answer goes out: a query the parser refuses.
#[derive(Debug, PartialEq, Eq)]
pub enum QueryOutcome {
    Response(Vec<u8>),
    UnknownProfile,
}

pub(super) struct Inflight {
    notify: Arc<Notify>,
    /// Shared wire reply (including uncacheable SERVFAIL, TC=1, or TTL=0 responses)
    /// and its question end offset so followers never stampede upstream.
    result: OnceLock<Result<(Vec<u8>, Option<usize>), ()>>,
}

impl Inflight {
    fn new() -> Self {
        Self { notify: Arc::new(Notify::new()), result: OnceLock::new() }
    }
}

fn rewrite_flight_reply(mut wire: Vec<u8>, q_end: Option<usize>, txid: u16, q_wire: Option<&[u8]>) -> Vec<u8> {
    if wire.len() >= 12 {
        wire[0..2].copy_from_slice(&txid.to_be_bytes());
        if let (Some(end), Some(qq)) = (q_end, q_wire) {
            if end == 12 + qq.len() && end <= wire.len() {
                wire[12..end].copy_from_slice(qq);
            }
        }
    }
    wire
}

impl Engine {
    pub async fn handle_query(&self, profile_id: &str, device: Option<&str>, query: &[u8]) -> QueryOutcome {
        self.handle_query_with_transport(profile_id, device, "DNS", query).await
    }

    pub async fn handle_query_with_transport(
        &self,
        profile_id: &str,
        device: Option<&str>,
        transport: &'static str,
        query: &[u8],
    ) -> QueryOutcome {
        self.handle_from(profile_id, device, transport, query, None).await
    }

    pub(crate) async fn handle_from(
        &self,
        profile_id: &str,
        device: Option<&str>,
        transport: &'static str,
        query: &[u8],
        linked_ip: Option<IpAddr>,
    ) -> QueryOutcome {
        // Read the log epoch before loading the profile snapshot so a query
        // observing `log_enabled: true` from before a disable/clear/re-enable
        // cycle is guaranteed to carry an older epoch than the cleared slot.
        let log_epoch = self.log_epoch(profile_id);
        let Some(hot) = self.store.get_hot(profile_id) else {
            return QueryOutcome::UnknownProfile;
        };
        let config = &hot.config;
        let Ok(q) = dns::question(query) else {
            return QueryOutcome::Response(Vec::new());
        };
        if config.suspended {
            let mut refused = dns::servfail_response(query).unwrap_or_default();
            if let Some(flags) = refused.get_mut(3) {
                *flags = (*flags & 0xf0) | 5;
            }
            return QueryOutcome::Response(refused);
        }
        // Record activity on receipt, even if resolution later times out.
        if let Some(ip) = linked_ip {
            if !self.store.note_query(ip, profile_id) {
                return QueryOutcome::Response(Vec::new());
            }
        }
        if let Some(nonce) = self.probe_nonce(&q.name) {
            self.record_probe(nonce, profile_id, device, transport);
            return QueryOutcome::Response(dns::nxdomain_response(query).unwrap_or_default());
        }
        let index = self.index.load();
        let collect_lists = config.log_enabled;
        let verdict = match self.judge(&hot, &index, &q.name, Some(q.qtype), unix_secs(), collect_lists) {
            Judged::Local { kind, reason, lists } => {
                let response = local_response(query, &kind).unwrap_or_default();
                self.record(
                    profile_id,
                    config,
                    log_epoch,
                    device,
                    &q,
                    Outcome { blocked: kind.blocks(), reason, lists },
                );
                return QueryOutcome::Response(response);
            }
            Judged::Forward(verdict) => verdict,
        };

        let Some(clean) = without_client_subnet(query, q.end) else {
            return QueryOutcome::Response(dns::servfail_response(query).unwrap_or_default());
        };
        let query = clean.as_ref();
        let mut response = if is_cacheable_query(query) {
            let (_, do_bit) = dns::edns_info(query);
            let cd_bit = query.get(3).is_some_and(|b| b & 0x10 != 0);
            let cache_key = CacheKey::new(&q.name, q.qtype, q.qclass, config.upstream, do_bit, cd_bit);
            let q_wire = query.get(12..q.end);
            self.resolve_cached(profile_id, &cache_key, q.id, q_wire, config.upstream, query).await
        } else {
            let sem = self.profile_upstream_sem(profile_id);
            match tokio::time::timeout(PROFILE_UPSTREAM_WAIT, sem.acquire_owned()).await {
                Ok(Ok(_permit)) => self.upstream.resolve(config.upstream, query).await.ok(),
                _ => None,
            }
        };
        let mut response = match response.take() {
            Some(wire) => wire,
            None => {
                self.metrics.upstream_errors.fetch_add(1, Relaxed);
                self.count(profile_id, false);
                return QueryOutcome::Response(dns::servfail_response(query).unwrap_or_default());
            }
        };

        let outcome = match self.review(&hot, &index, &q.name, verdict, &response, collect_lists) {
            Some((reason, lists)) => {
                response = dns::blocked_response(query, SHORT_TTL).unwrap_or_default();
                Outcome { blocked: true, reason, lists }
            }
            None => {
                if policy::verdict_short_ttl(verdict) {
                    let _ = dns::cap_ttl(&mut response, SHORT_TTL);
                }
                Outcome { blocked: false, reason: pass_reason(verdict), lists: Vec::new() }
            }
        };
        self.record(profile_id, config, log_epoch, device, &q, outcome);
        QueryOutcome::Response(response)
    }

    /// Cache lookup with single-flight coalescing so concurrent cache misses for
    /// the same question share one upstream DoT round-trip.
    async fn resolve_cached(
        &self,
        profile_id: &str,
        key: &CacheKey,
        txid: u16,
        q_wire: Option<&[u8]>,
        upstream: crate::store::UpstreamChoice,
        query: &[u8],
    ) -> Option<Vec<u8>> {
        if let Some(hit) = self.cache.get_key(key, txid, q_wire) {
            self.metrics.cache_hits.fetch_add(1, Relaxed);
            return Some(hit);
        }
        self.metrics.cache_misses.fetch_add(1, Relaxed);
        // Join an in-flight lookup if one is already running for this exact key.
        // Calling `notified_owned()` before releasing the occupied entry snapshots
        // `notify_waiters_calls` so the leader's removal + notify cannot be missed.
        enum Flight {
            Leader(Arc<Inflight>),
            Follower(Arc<Inflight>, tokio::sync::futures::OwnedNotified),
        }
        let flight = match self.inflight.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Occupied(e) => {
                let entry = e.get().clone();
                let notified = entry.notify.clone().notified_owned();
                Flight::Follower(entry, notified)
            }
            dashmap::mapref::entry::Entry::Vacant(e) => {
                let entry = Arc::new(Inflight::new());
                e.insert(entry.clone());
                Flight::Leader(entry)
            }
        };
        let entry = match flight {
            Flight::Follower(entry, notified) => {
                notified.await;
                return match entry.result.get() {
                    Some(Ok((wire, q_end))) => Some(rewrite_flight_reply(wire.clone(), *q_end, txid, q_wire)),
                    Some(Err(())) => None,
                    // Leader was cancelled/dropped while still pending; recover.
                    None => self.upstream.resolve(upstream, query).await.ok(),
                };
            }
            Flight::Leader(entry) => entry,
        };
        struct InflightGuard<'a> {
            map: &'a DashMap<CacheKey, Arc<Inflight>>,
            key: CacheKey,
            entry: Arc<Inflight>,
            removed: bool,
        }
        impl Drop for InflightGuard<'_> {
            fn drop(&mut self) {
                if !self.removed {
                    self.map.remove(&self.key);
                }
                self.entry.notify.notify_waiters();
            }
        }
        let mut guard = InflightGuard { map: &self.inflight, key: key.clone(), entry, removed: false };
        let sem = self.profile_upstream_sem(profile_id);
        let Ok(Ok(_upstream_permit)) = tokio::time::timeout(PROFILE_UPSTREAM_WAIT, sem.acquire_owned()).await else {
            let _ = guard.entry.result.set(Err(()));
            return None;
        };
        match self.upstream.resolve(upstream, query).await {
            Ok(wire) => {
                self.cache.put_key(key.clone(), &wire);
                // Remove from map first so Arc::strong_count reflects only actual followers
                // (1 = leader only, >= 2 = at least one follower waiting), avoiding a full
                // wire clone on every uncontended cache miss.
                guard.map.remove(&guard.key);
                guard.removed = true;
                if Arc::strong_count(&guard.entry) > 1 {
                    let q_end = dns::question(&wire).ok().map(|q| q.end);
                    let _ = guard.entry.result.set(Ok((wire.clone(), q_end)));
                }
                Some(wire)
            }
            Err(_) => {
                let _ = guard.entry.result.set(Err(()));
                None
            }
        }
    }

    fn profile_upstream_sem(&self, profile_id: &str) -> Arc<Semaphore> {
        if let Some(s) = self.upstream_permits.get(profile_id) {
            return s.clone();
        }
        self.upstream_permits
            .entry(profile_id.to_owned())
            .or_insert_with(|| Arc::new(Semaphore::new(MAX_UPSTREAM_PER_PROFILE)))
            .clone()
    }
}

fn local_response(query: &[u8], kind: &Local) -> Result<Vec<u8>, dns::DnsError> {
    match kind {
        Local::Blocked => dns::blocked_response(query, SHORT_TTL),
        Local::NxDomain => dns::nxdomain_response(query),
        Local::Address(IpAddr::V4(a)) => dns::address_response(query, SHORT_TTL, Some(a.octets()), None),
        Local::Address(IpAddr::V6(a)) => dns::address_response(query, SHORT_TTL, None, Some(a.octets())),
    }
}
