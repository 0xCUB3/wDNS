//! Track profile and link changes on the primary and apply deltas on replicas.

use super::{now_secs, HotProfile, Link, ProfileConfig, Store};
use crate::lock;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

/// What changed since this process started, by sequence number, for replicas
/// (`cluster.rs`). Another process, or a reload from disk, has another epoch,
/// and replicas then take everything again.
pub(super) struct Changes {
    epoch: u64,
    seq: u64,
    profiles: HashMap<String, u64>,
    links: HashMap<IpAddr, u64>,
}

/// Past this many entries, a full copy costs about the same.
const MAX_CHANGES: usize = 200_000;

impl Changes {
    pub(super) fn new() -> Self {
        // Never 0, which a new replica sends.
        Self {
            epoch: rand::thread_rng().gen_range(1..=u64::MAX),
            seq: 0,
            profiles: HashMap::new(),
            links: HashMap::new(),
        }
    }
}

/// Changed profiles and links. None is a deleted one. When `full`, anything not named is gone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delta {
    pub epoch: u64,
    pub seq: u64,
    pub full: bool,
    pub profiles: Vec<(String, Option<ProfileConfig>)>,
    pub links: Vec<(IpAddr, Option<String>)>,
    // Keep the ownership field readable by older replicas during rollout.
    #[serde(default)]
    pub link_times: HashMap<IpAddr, (u64, u64)>,
    #[serde(default)]
    pub link_ttl: Option<u64>,
}

/// Profiles whose in-memory log or counters must go after a delta.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub removed: Vec<String>,
    pub log_disabled: Vec<String>,
}

impl Store {
    /// Notes changes for replicas. Call after the in-memory maps have them.
    pub(super) fn changed<'a>(
        &self,
        profiles: impl IntoIterator<Item = &'a str>,
        links: impl IntoIterator<Item = IpAddr>,
    ) {
        let mut c = lock(&self.changes);
        c.seq += 1;
        let seq = c.seq;
        c.profiles.extend(profiles.into_iter().map(|id| (id.to_owned(), seq)));
        c.links.extend(links.into_iter().map(|ip| (ip, seq)));
        if c.profiles.len() + c.links.len() > MAX_CHANGES {
            *c = Changes::new();
        }
    }

    /// Everything that changed after `seq`, or a full copy for another epoch.
    /// A change made while this runs may be included early and comes again next time.
    pub fn changes_since(&self, epoch: u64, seq: u64) -> Delta {
        let (now, profiles, links) = {
            let c = lock(&self.changes);
            let now = (c.epoch, c.seq);
            if c.epoch != epoch || seq > c.seq {
                (now, None, None)
            } else {
                let ids: Vec<String> = c.profiles.iter().filter(|(_, s)| **s > seq).map(|(id, _)| id.clone()).collect();
                let ips: Vec<IpAddr> = c.links.iter().filter(|(_, s)| **s > seq).map(|(ip, _)| *ip).collect();
                (now, Some(ids), Some(ips))
            }
        };
        let full = profiles.is_none();
        let profiles = match profiles {
            Some(ids) => ids
                .into_iter()
                .map(|id| {
                    let config = self.configs.get(&id).map(|h| h.config.clone());
                    (id, config)
                })
                .collect(),
            None => self.configs.iter().map(|e| (e.key().clone(), Some(e.value().config.clone()))).collect(),
        };
        let at = now_secs();
        let mut link_times = HashMap::new();
        let ips = links.unwrap_or_else(|| self.linked.iter().map(|e| *e.key()).collect());
        let links = ips
            .into_iter()
            .map(|ip| {
                let owner = self.linked.get(&ip).filter(|link| self.live(link, at)).map(|link| {
                    link_times.insert(ip, (link.linked_at, link.last_seen));
                    link.id.clone()
                });
                (ip, owner)
            })
            .collect();
        Delta {
            epoch: now.0,
            seq: now.1,
            full,
            profiles,
            links,
            link_times,
            link_ttl: Some(self.link_ttl.load(Relaxed)),
        }
    }

    // Keep locally observed activity across a reload or a concurrent sync.
    pub(super) fn install_link(&self, ip: IpAddr, mut link: Link) {
        self.linked
            .entry(ip)
            .and_modify(|old| {
                if old.same_link(&link) {
                    link.last_seen = link.last_seen.max(old.last_seen);
                }
                *old = link.clone();
            })
            .or_insert(link);
    }

    /// Applies the primary's changes to the in-memory maps. A replica's database stays empty.
    pub fn apply(&self, delta: Delta) -> Applied {
        let mut applied = Applied::default();
        if delta.full {
            let ids: HashSet<&str> = delta.profiles.iter().map(|(id, _)| id.as_str()).collect();
            self.configs.retain(|id, _| {
                let keep = ids.contains(id.as_str());
                if !keep {
                    applied.removed.push(id.clone());
                }
                keep
            });
            let ips: HashSet<IpAddr> = delta.links.iter().map(|(ip, _)| *ip).collect();
            self.linked.retain(|ip, _| ips.contains(ip));
        }
        for (id, config) in delta.profiles {
            match config {
                Some(config) => {
                    let logs = config.log_enabled;
                    let log_gen = config.log_generation;
                    let before = self.configs.insert(id.clone(), Arc::new(HotProfile::with_id(&id, config)));
                    if before
                        .as_ref()
                        .is_some_and(|b| (b.config.log_enabled && !logs) || log_gen > b.config.log_generation)
                    {
                        applied.log_disabled.push(id);
                    }
                }
                None => {
                    if self.configs.remove(&id).is_some() {
                        applied.removed.push(id);
                    }
                }
            }
        }
        if let Some(ttl) = delta.link_ttl {
            self.set_link_ttl(ttl);
        }
        for (ip, owner) in delta.links {
            match owner {
                Some(id) => {
                    let (linked, seen) = delta.link_times.get(&ip).copied().unwrap_or_else(|| (now_secs(), now_secs()));
                    self.install_link(ip, Link::new(id, linked, seen));
                }
                None => drop(self.linked.remove(&ip)),
            }
        }
        applied
    }
}
