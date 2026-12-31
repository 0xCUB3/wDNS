//! Stored profile settings and the compiled rules used on the DNS query path.

use super::{
    ct_eq, linked_ips_of, new_profile_id, now_secs, profile_key, random_token, token_hash, Store, StoreError,
    StoreResult,
};
use crate::lock;
use arc_swap::ArcSwapOption;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamChoice {
    #[default]
    Cloudflare,
    Quad9,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteRule {
    pub name: String,
    pub address: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomList {
    #[serde(default)]
    pub id: String,
    pub url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileConfig {
    /// Server-owned. Older config JSON defaults to active.
    pub suspended: bool,
    pub name: String,
    pub enabled: bool,
    pub paused_until: u64,
    pub selected_lists: Vec<String>,
    pub custom_lists: Vec<CustomList>,
    pub blocked: Vec<String>,
    pub allowed: Vec<String>,
    pub rewrites: Vec<RewriteRule>,
    pub exceptions_enabled: bool,
    pub uncloak_cnames: bool,
    pub block_rebinding: bool,
    pub stop_bypasses: bool,
    /// When `stop_bypasses` is on, keep Apple's privacy relay reachable by
    /// default so devices running the wDNS iOS app behind a wDNS Everywhere router
    /// keep working. Turning this off blocks Private Relay network-wide.
    pub keep_apple_relay: bool,
    pub upstream: UpstreamChoice,
    /// Query logging is always off unless the user turns it on.
    pub log_enabled: bool,
    /// Monotonic generation bumped whenever logs are cleared or disabled, so
    /// slow or disconnected replicas can never resurface pre-clear entries.
    #[serde(default)]
    pub log_generation: u64,
    /// Unix timestamp (seconds) of the last log clear/disable; entries older than this are discarded.
    #[serde(default)]
    pub log_cleared_at: u64,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            suspended: false,
            name: String::new(),
            enabled: true,
            paused_until: 0,
            selected_lists: vec!["hagezi-pro".into(), "hagezi-tif".into()],
            custom_lists: Vec::new(),
            blocked: Vec::new(),
            allowed: Vec::new(),
            rewrites: Vec::new(),
            exceptions_enabled: true,
            uncloak_cnames: true,
            block_rebinding: true,
            stop_bypasses: true,
            keep_apple_relay: true,
            upstream: UpstreamChoice::default(),
            log_enabled: false,
            log_generation: 0,
            log_cleared_at: 0,
        }
    }
}

/// Returned once by `create_profile`. The raw tokens are never stored.
#[derive(Clone, Debug, Serialize)]
pub struct CreatedProfile {
    pub id: String,
    pub admin_token: String,
    pub link_token: String,
    pub config: ProfileConfig,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProfileRecord {
    pub id: String,
    pub config: ProfileConfig,
    pub linked_ips: Vec<IpAddr>,
    pub created_at: u64,
    pub updated_at: u64,
    pub stats_since: u64,
}

/// Pre-indexed hot-path view of a `ProfileConfig` so DNS queries run in
/// O(labels) with zero per-query linear scans over custom rules or list IDs.
pub struct HotProfile {
    pub config: ProfileConfig,
    pub blocked: HashSet<String>,
    pub allowed: HashSet<String>,
    pub rewrites: HashMap<String, (Option<IpAddr>, Option<IpAddr>)>,
    /// Precomputed rate-limiter key for this profile (avoids SHA-256 per DNS query).
    pub rate_key: IpAddr,
    cached_mask: ArcSwapOption<(u64, u64)>,
}

impl HotProfile {
    pub fn new(config: ProfileConfig) -> Self {
        Self::with_id("", config)
    }

    pub fn with_id(id: &str, config: ProfileConfig) -> Self {
        let blocked = config.blocked.iter().cloned().collect();
        let allowed = config.allowed.iter().cloned().collect();
        let mut rewrites: HashMap<String, (Option<IpAddr>, Option<IpAddr>)> = HashMap::new();
        for r in &config.rewrites {
            if let Ok(ip) = r.address.parse::<IpAddr>() {
                let slot = rewrites.entry(r.name.clone()).or_default();
                match ip {
                    IpAddr::V4(_) if slot.0.is_none() => slot.0 = Some(ip),
                    IpAddr::V6(_) if slot.1.is_none() => slot.1 = Some(ip),
                    _ => {}
                }
            }
        }
        Self { config, blocked, allowed, rewrites, rate_key: profile_key(id), cached_mask: ArcSwapOption::empty() }
    }

    pub fn list_mask(&self, index: &wdns_core::multi::MultiIndex) -> u64 {
        let gen = index.generation();
        if let Some(pair) = self.cached_mask.load().as_deref() {
            if pair.0 == gen {
                return pair.1;
            }
        }
        let mask = index.mask_for_ids(&self.config.selected_lists);
        self.cached_mask.store(Some(Arc::new((gen, mask))));
        mask
    }
}

impl Store {
    /// Creates a profile with a fresh admin token and link token.
    pub fn create_profile(&self, name: &str) -> StoreResult<CreatedProfile> {
        let conn = lock(&self.conn);
        let id = loop {
            let candidate = new_profile_id();
            let taken =
                conn.query_row("SELECT 1 FROM profiles WHERE id = ?1", [&candidate], |_| Ok(())).optional()?.is_some();
            if !taken {
                break candidate;
            }
        };
        let admin_token = random_token();
        let link_token = random_token();
        let config = ProfileConfig { name: name.to_owned(), ..ProfileConfig::default() };
        let now = now_secs();
        conn.execute(
            "INSERT INTO profiles (id, admin_hash, link_hash, config_json, created_at, updated_at, stats_since)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                token_hash(&admin_token),
                token_hash(&link_token),
                serde_json::to_string(&config)?,
                now,
                now,
                now
            ],
        )?;
        self.configs.insert(id.clone(), Arc::new(HotProfile::with_id(&id, config.clone())));
        self.changed([id.as_str()], []);
        Ok(CreatedProfile { id, admin_token, link_token, config })
    }

    pub fn verify_admin(&self, id: &str, token: &str) -> StoreResult<bool> {
        let candidate = token_hash(token);
        let conn = lock(&self.conn);
        let stored: Option<Vec<u8>> =
            conn.query_row("SELECT admin_hash FROM profiles WHERE id = ?1", [id], |r| r.get(0)).optional()?;
        Ok(stored.is_some_and(|hash| ct_eq(&hash, &candidate)))
    }

    /// The hot-path compiled profile, read from memory.
    pub fn get_hot(&self, id: &str) -> Option<Arc<HotProfile>> {
        self.configs.get(id).map(|c| c.value().clone())
    }

    /// The profile config, read from memory.
    pub fn get_config(&self, id: &str) -> Option<Arc<ProfileConfig>> {
        self.configs.get(id).map(|c| Arc::new(c.value().config.clone()))
    }

    pub fn get_profile(&self, id: &str) -> StoreResult<Option<ProfileRecord>> {
        let conn = lock(&self.conn);
        let row = conn
            .query_row(
                "SELECT config_json, created_at, updated_at, stats_since FROM profiles WHERE id = ?1",
                [id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?, r.get::<_, u64>(2)?, r.get::<_, u64>(3)?)),
            )
            .optional()?;
        let Some((json, created_at, updated_at, stats_since)) = row else {
            return Ok(None);
        };
        Ok(Some(ProfileRecord {
            id: id.to_owned(),
            config: serde_json::from_str(&json)?,
            linked_ips: linked_ips_of(&conn, id)?
                .into_iter()
                .filter(|ip| self.profile_for_ip(*ip).as_deref() == Some(id))
                .collect(),
            created_at,
            updated_at,
            stats_since: if stats_since > 0 { stats_since } else { created_at },
        }))
    }

    pub fn update_config(&self, id: &str, config: ProfileConfig) -> StoreResult<()> {
        let conn = lock(&self.conn);
        let json = serde_json::to_string(&config)?;
        let changed = conn.execute(
            "UPDATE profiles SET config_json = ?1, updated_at = ?2 WHERE id = ?3",
            params![json, now_secs(), id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        self.configs.insert(id.to_owned(), Arc::new(HotProfile::with_id(id, config)));
        self.changed([id], []);
        Ok(())
    }

    /// Atomically reads, mutates, and persists a profile config under the SQLite
    /// write lock so concurrent pauses and edits never overwrite each other.
    pub fn mutate_config<F, T, E>(&self, id: &str, mutate: F) -> Result<(ProfileConfig, ProfileConfig, T), E>
    where
        F: FnOnce(&ProfileConfig) -> Result<(ProfileConfig, T), E>,
        E: From<StoreError>,
    {
        let conn = lock(&self.conn);
        let current = self.configs.get(id).map(|c| c.value().config.clone()).ok_or(StoreError::NotFound)?;
        let (next, out) = mutate(&current)?;
        let json = serde_json::to_string(&next).map_err(StoreError::from)?;
        let changed = conn
            .execute(
                "UPDATE profiles SET config_json = ?1, updated_at = ?2 WHERE id = ?3",
                params![json, now_secs(), id],
            )
            .map_err(StoreError::from)?;
        if changed == 0 {
            return Err(StoreError::NotFound.into());
        }
        self.configs.insert(id.to_owned(), Arc::new(HotProfile::with_id(id, next.clone())));
        self.changed([id], []);
        Ok((current, next, out))
    }

    /// All distinct custom lists referenced by any profile, for startup loading,
    /// periodic refresh, and garbage collection.
    pub fn all_custom_lists(&self) -> Vec<CustomList> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for entry in &self.configs {
            for cl in &entry.value().config.custom_lists {
                if seen.insert(cl.id.clone()) {
                    out.push(cl.clone());
                }
            }
        }
        out
    }

    /// Deletes a profile and its links (the foreign key cascades).
    pub fn delete_profile(&self, id: &str) -> StoreResult<bool> {
        let conn = lock(&self.conn);
        let removed = conn.execute("DELETE FROM profiles WHERE id = ?1", [id])?;
        self.configs.remove(id);
        let mut unlinked = Vec::new();
        self.linked.retain(|ip, owner| {
            let keep = owner.id.as_str() != id;
            if !keep {
                unlinked.push(*ip);
            }
            keep
        });
        self.changed([id], unlinked);
        Ok(removed > 0)
    }

    pub fn profile_count(&self) -> StoreResult<usize> {
        let conn = lock(&self.conn);
        Ok(conn.query_row("SELECT COUNT(*) FROM profiles", [], |r| r.get::<_, usize>(0))?)
    }

    /// Lock-free count of loaded profiles (for metrics and creation caps).
    pub fn profile_count_fast(&self) -> usize {
        self.configs.len()
    }

    /// Persisted lifetime `(queries, blocked)` totals for every profile with non-zero counts.
    pub fn all_stats(&self) -> StoreResult<HashMap<String, (u64, u64)>> {
        let conn = lock(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT id, total_queries, total_blocked FROM profiles WHERE total_queries > 0 OR total_blocked > 0",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, (r.get::<_, i64>(1)?.max(0) as u64, r.get::<_, i64>(2)?.max(0) as u64)))
        })?;
        let mut out = HashMap::new();
        for row in rows {
            let (id, counts) = row?;
            out.insert(id, counts);
        }
        Ok(out)
    }

    /// Adds batched `(profile_id, queries_delta, blocked_delta)` counts in one transaction.
    pub fn add_stats(&self, deltas: &[(String, u64, u64)]) -> StoreResult<()> {
        if deltas.is_empty() {
            return Ok(());
        }
        let mut conn = lock(&self.conn);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        {
            let mut stmt = tx.prepare_cached(
                "UPDATE profiles SET total_queries = total_queries + ?1, total_blocked = total_blocked + ?2 WHERE id = ?3",
            )?;
            for (id, q, b) in deltas {
                if *q == 0 && *b == 0 {
                    continue;
                }
                stmt.execute(params![(*q).min(i64::MAX as u64) as i64, (*b).min(i64::MAX as u64) as i64, id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Resets a profile's persisted lifetime counters back to zero and updates `stats_since`.
    pub fn reset_stats(&self, id: &str) -> StoreResult<u64> {
        let conn = lock(&self.conn);
        let since = now_secs();
        let changed = conn.execute(
            "UPDATE profiles SET total_queries = 0, total_blocked = 0, stats_since = ?1 WHERE id = ?2",
            params![since, id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(since)
    }
}
