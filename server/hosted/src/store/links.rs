//! IP leases, token rotation and batched DNS activity updates.

use super::{
    linked_ips_of, now_secs, profile_exists, random_token, token_hash, Link, Store, StoreError, StoreResult,
    MAX_LINKED_IPS,
};
use crate::lock;
use rusqlite::{params, OptionalExtension};
use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

impl Store {
    /// Links `ip` to the profile. Rejects with `Conflict` if `ip` is currently
    /// linked to a different profile. Relinking moves it to the newest slot,
    /// and a sixth device evicts the least recently linked one.
    pub fn link_ip(&self, id: &str, ip: IpAddr) -> StoreResult<()> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        if !profile_exists(&tx, id)? {
            return Err(StoreError::NotFound);
        }
        if self.get_hot(id).is_some_and(|hot| hot.config.suspended) {
            return Err(StoreError::Suspended);
        }
        let now = now_secs();
        let ip_text = ip.to_string();
        if let Some((owner, seen)) = tx
            .query_row("SELECT profile_id, MAX(updated_at, last_seen) FROM linked_ips WHERE ip = ?1", [&ip_text], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?))
            })
            .optional()?
        {
            let active = now.saturating_sub(seen) < self.link_ttl.load(Relaxed) || self.profile_for_ip(ip).is_some();
            if owner != id && active {
                return Err(StoreError::Conflict);
            }
        }
        tx.execute("DELETE FROM linked_ips WHERE ip = ?1", [&ip_text])?;
        tx.execute(
            "INSERT INTO linked_ips (ip, profile_id, updated_at, last_seen) VALUES (?1, ?2, ?3, ?3)",
            params![ip_text, id, now],
        )?;
        // Never evict a live device to keep an expired one.
        let mut active = 0;
        let mut stale = Vec::new();
        for other in linked_ips_of(&tx, id)?.into_iter().rev() {
            if other == ip || self.profile_for_ip(other).is_some() {
                active += 1;
                if active <= MAX_LINKED_IPS {
                    continue;
                }
            }
            tx.execute("DELETE FROM linked_ips WHERE ip = ?1", [other.to_string()])?;
            stale.push(other);
        }
        tx.commit()?;
        for old in &stale {
            self.linked.remove_if(old, |_, owner| owner.id.as_str() == id);
        }
        self.linked.insert(ip, Link::new(id.to_owned(), now, now));
        self.changed([], stale.into_iter().chain([ip]));
        Ok(())
    }

    pub fn unlink_ip(&self, id: &str, ip: IpAddr) -> StoreResult<bool> {
        let conn = lock(&self.conn);
        let removed =
            conn.execute("DELETE FROM linked_ips WHERE profile_id = ?1 AND ip = ?2", params![id, ip.to_string()])?;
        self.linked.remove_if(&ip, |_, owner| owner.id.as_str() == id);
        self.changed([], [ip]);
        Ok(removed > 0)
    }

    /// Links `ip` to whichever profile owns `link_token`. Returns that profile's id.
    pub fn link_ip_by_token(&self, link_token: &str, ip: IpAddr) -> StoreResult<Option<String>> {
        let owner: Option<String> = lock(&self.conn)
            .query_row("SELECT id FROM profiles WHERE link_hash = ?1", [token_hash(link_token)], |r| r.get(0))
            .optional()?;
        let Some(id) = owner else {
            return Ok(None);
        };
        self.link_ip(&id, ip)?;
        Ok(Some(id))
    }

    /// Issues a new link token and retires the old one at once. Returns the raw
    /// token; only its hash is stored.
    pub fn rotate_link_token(&self, id: &str) -> StoreResult<String> {
        let conn = lock(&self.conn);
        let token = random_token();
        let changed = conn.execute(
            "UPDATE profiles SET link_hash = ?1, updated_at = ?2 WHERE id = ?3",
            params![token_hash(&token), now_secs(), id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(token)
    }

    pub fn set_link_ttl(&self, secs: u64) {
        self.link_ttl.store(secs, Relaxed);
    }

    pub fn maintenance_interval(&self) -> Duration {
        Duration::from_secs((self.link_ttl.load(Relaxed) / 4).clamp(1, 300))
    }

    pub(super) fn live(&self, link: &Link, now: u64) -> bool {
        now.saturating_sub(link.last_seen) < self.link_ttl.load(Relaxed)
    }

    /// Lookups (including TCP accepts and portal reads) never extend a lease.
    pub fn profile_for_ip(&self, ip: IpAddr) -> Option<String> {
        self.linked.get(&ip).filter(|link| self.live(link, now_secs())).map(|link| link.id.clone())
    }

    /// Only accepted DNS queries refresh the address. No SQLite on the hot path.
    pub(crate) fn note_query(&self, ip: IpAddr, id: &str) -> bool {
        if let Some(mut link) = self.linked.get_mut(&ip) {
            let now = now_secs();
            if link.id == id && self.live(&link, now) {
                link.last_seen = now.max(link.last_seen);
                return true;
            }
        }
        false
    }

    pub(crate) fn pending_activity(&self) -> Vec<(IpAddr, Link)> {
        self.linked.iter().filter(|e| e.last_seen > e.saved).map(|e| (*e.key(), e.clone())).collect()
    }

    pub(crate) fn mark_saved(&self, updates: &[(IpAddr, Link)]) {
        for (ip, saved) in updates {
            if let Some(mut link) = self.linked.get_mut(ip).filter(|l| l.same_link(saved)) {
                link.saved = link.saved.max(saved.last_seen);
            }
        }
    }

    /// A delayed replica report cannot revive an expired, removed or reassigned address.
    pub(crate) fn merge_activity(&self, updates: Vec<(IpAddr, Link)>) {
        let now = now_secs();
        for (ip, seen) in updates {
            if let Some(mut link) = self.linked.get_mut(&ip).filter(|l| l.same_link(&seen) && self.live(l, now)) {
                link.last_seen = link.last_seen.max(seen.last_seen.min(now));
            }
        }
    }

    /// Batch writes and replicate them after commit. Expiration is enforced on
    /// every read, even between sweeps and on disconnected replicas.
    pub fn flush_links(&self) -> StoreResult<()> {
        let mut conn = lock(&self.conn);
        let now = now_secs();
        let mut expired = Vec::new();
        let mut updates = Vec::new();
        for link in &self.linked {
            if !self.live(&link, now) {
                expired.push((*link.key(), link.value().clone()));
            } else if link.last_seen > link.saved {
                updates.push((*link.key(), link.value().clone()));
            }
        }
        if expired.is_empty() && updates.is_empty() {
            return Ok(());
        }
        let tx = conn.transaction()?;
        {
            let mut delete = tx.prepare(
                "DELETE FROM linked_ips WHERE ip = ?1 AND profile_id = ?2 AND updated_at = ?3 AND last_seen <= ?4",
            )?;
            for (ip, link) in &expired {
                delete.execute(params![ip.to_string(), link.id, link.linked_at, link.last_seen])?;
            }
            let mut update = tx.prepare(
                "UPDATE linked_ips SET last_seen = ?1 WHERE ip = ?2 AND profile_id = ?3 AND updated_at = ?4",
            )?;
            for (ip, link) in &updates {
                update.execute(params![link.last_seen, ip.to_string(), link.id, link.linked_at])?;
            }
        }
        tx.commit()?;
        for (ip, _) in &expired {
            self.linked.remove(ip);
        }
        self.mark_saved(&updates);
        self.changed([], expired.into_iter().chain(updates).map(|(ip, _)| ip));
        Ok(())
    }
}
