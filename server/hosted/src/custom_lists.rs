//! Custom remote filter lists for wDNS Everywhere.
//!
//! Each distinct HTTPS URL is fetched safely (HTTPS port 443 only, public IPs
//! only on every hop, TCP pinned to the validated IP, bounded size and timeout),
//! compiled into a single-list `MultiIndex`, cached in memory and on disk, and
//! shared across every profile that subscribes to it.

mod cache;
mod fetch;
mod response;
#[cfg(test)]
mod tests;
mod url;

use cache::persist_entry;
pub use fetch::fetch_https_public;
pub(crate) use response::{read_http_response, HttpOutcome};
pub use url::{is_public_ip, validate_custom_url, ParsedUrl};

use crate::lock;
use crate::store::{now_secs, CustomList};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{Mutex, Semaphore};
use tracing::warn;
use wdns_core::multi::MultiIndex;

pub const MAX_CUSTOM_LISTS_PER_PROFILE: usize = 10;
pub const MAX_GLOBAL_CUSTOM_LISTS: usize = 200;
pub const MAX_CUSTOM_LIST_BYTES: usize = 10 * 1024 * 1024;
/// Global cap on compiled custom-list index bytes held across all profiles.
pub const MAX_GLOBAL_CUSTOM_LIST_BYTES: usize = 256 * 1024 * 1024;
pub const REFRESH_INTERVAL_SECS: u64 = 24 * 3600;
const MAX_CONCURRENT_FETCHES: usize = 4;
const MAX_CONCURRENT_COMPILES: usize = 2;

pub type FetchFuture = Pin<Box<dyn Future<Output = Result<String, String>> + Send>>;
pub type FetchFn = Arc<dyn Fn(String) -> FetchFuture + Send + Sync>;

/// Status of a custom list, returned to the portal UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomListStatus {
    pub id: String,
    pub url: String,
    pub domains: u64,
    pub updated_at: u64,
    #[serde(default)]
    pub content_hash: String,
    pub error: Option<String>,
}

struct CachedList {
    index: Arc<MultiIndex>,
    byte_size: usize,
    status: CustomListStatus,
}

/// Deterministic ID matching iOS, macOS, Android, and `wdnsd`: `url-<16hex>`.
pub fn custom_list_id(url: &str) -> String {
    let digest = Sha256::digest(url.as_bytes());
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("url-{hex}")
}

/// Shared custom-list cache + fetcher across all hosted profiles.
pub struct CustomListManager {
    dir: Option<PathBuf>,
    entries: DashMap<String, Arc<CachedList>>,
    inflight: DashMap<String, Arc<Mutex<()>>>,
    /// Tracks new IDs being fetched so concurrent requests cannot exceed `MAX_GLOBAL_CUSTOM_LISTS`.
    reserved_new: std::sync::Mutex<HashSet<String>>,
    fetch_sem: Arc<Semaphore>,
    compile_sem: Arc<Semaphore>,
    gen_counter: AtomicU64,
    fetcher: FetchFn,
}

struct ReserveGuard<'a> {
    set: &'a std::sync::Mutex<HashSet<String>>,
    id: String,
}

impl Drop for ReserveGuard<'_> {
    fn drop(&mut self) {
        lock(self.set).remove(&self.id);
    }
}

struct InflightGuard<'a> {
    map: &'a DashMap<String, Arc<Mutex<()>>>,
    id: String,
    lock: Arc<Mutex<()>>,
    permit: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        drop(self.permit.take());
        self.map.remove_if(&self.id, |_, v| Arc::ptr_eq(v, &self.lock) && Arc::strong_count(v) == 2);
    }
}

impl CustomListManager {
    pub fn new(dir: PathBuf) -> Self {
        Self::with_fetcher(Some(dir), Arc::new(|url| Box::pin(fetch_https_public(url))))
    }

    pub fn in_memory() -> Self {
        Self::with_fetcher(None, Arc::new(|url| Box::pin(fetch_https_public(url))))
    }

    pub fn with_fetcher(dir: Option<PathBuf>, fetcher: FetchFn) -> Self {
        Self {
            dir,
            entries: DashMap::new(),
            inflight: DashMap::new(),
            reserved_new: std::sync::Mutex::new(HashSet::new()),
            fetch_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_FETCHES)),
            compile_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_COMPILES)),
            gen_counter: AtomicU64::new(1),
            fetcher,
        }
    }

    /// Hot-path lookup: returns the compiled `MultiIndex` for a custom list ID.
    pub fn get_index(&self, id: &str) -> Option<Arc<MultiIndex>> {
        self.entries.get(id).map(|e| e.index.clone())
    }

    pub fn status(&self, id: &str) -> Option<CustomListStatus> {
        self.entries.get(id).map(|e| e.status.clone())
    }

    pub fn statuses(&self) -> Vec<CustomListStatus> {
        self.entries.iter().map(|e| e.status.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.entries.iter().map(|e| e.byte_size).sum()
    }

    async fn acquire_inflight(&self, id: &str) -> InflightGuard<'_> {
        let lock = self.inflight.entry(id.to_owned()).or_insert_with(|| Arc::new(Mutex::new(()))).clone();
        let permit = lock.clone().lock_owned().await;
        InflightGuard { map: &self.inflight, id: id.to_owned(), lock, permit: Some(permit) }
    }

    fn try_reserve_capacity(&self, id: &str) -> Result<Option<ReserveGuard<'_>>, String> {
        let mut reserved = lock(&self.reserved_new);
        if self.entries.contains_key(id) || reserved.contains(id) {
            return Ok(None);
        }
        if self.entries.len() + reserved.len() >= MAX_GLOBAL_CUSTOM_LISTS {
            return Err("Server custom list capacity reached. Try again later.".into());
        }
        reserved.insert(id.to_owned());
        Ok(Some(ReserveGuard { set: &self.reserved_new, id: id.to_owned() }))
    }

    /// Ensures `id` (`url`) is compiled and loaded. If already cached and fresh
    /// (<24h, no error), returns immediately without hitting the network.
    pub async fn ensure_loaded(&self, id: &str, url: &str) -> Result<CustomListStatus, String> {
        let now = now_secs();
        if let Some(existing) = self.entries.get(id) {
            if existing.status.error.is_none() && now.saturating_sub(existing.status.updated_at) < REFRESH_INTERVAL_SECS
            {
                return Ok(existing.status.clone());
            }
        }
        let _guard = self.acquire_inflight(id).await;

        let now = now_secs();
        if let Some(existing) = self.entries.get(id) {
            if existing.status.error.is_none() && now.saturating_sub(existing.status.updated_at) < REFRESH_INTERVAL_SECS
            {
                return Ok(existing.status.clone());
            }
        }
        let _reserve = self.try_reserve_capacity(id)?;
        self.fetch_and_store(id, url).await
    }

    async fn fetch_and_store(&self, id: &str, url: &str) -> Result<CustomListStatus, String> {
        let _fetch_permit =
            self.fetch_sem.clone().acquire_owned().await.map_err(|_| "Custom list fetcher unavailable.".to_owned())?;
        let text = (self.fetcher)(url.to_owned()).await?;
        drop(_fetch_permit);
        let now = now_secs();
        let digest = Sha256::digest(text.as_bytes());
        let content_hash: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        // Fast path: if fetched content matches what is already compiled, keep the
        // existing MultiIndex and content_hash without recompiling or rewriting `.wdnm`.
        if let Some(existing) = self.entries.get(id) {
            if !existing.status.content_hash.is_empty() && existing.status.content_hash == content_hash {
                let mut refreshed = existing.status.clone();
                refreshed.updated_at = now;
                refreshed.error = None;
                let updated = Arc::new(CachedList {
                    index: existing.index.clone(),
                    byte_size: existing.byte_size,
                    status: refreshed.clone(),
                });
                drop(existing);
                self.entries.insert(id.to_owned(), updated);
                return Ok(refreshed);
            }
        }
        let gen = self.gen_counter.fetch_add(1, Ordering::Relaxed);
        let id_owned = id.to_owned();
        let _compile_permit = self
            .compile_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "Custom list compiler unavailable.".to_owned())?;
        let index = tokio::task::spawn_blocking(move || MultiIndex::from_lists(gen, now, &[(&id_owned, &text)]))
            .await
            .map_err(|_| "Failed to compile custom list.".to_owned())??;
        drop(_compile_permit);
        let domains = index.lists().first().map_or(0, |m| m.domains);
        if domains == 0 && self.entries.get(id).is_some_and(|e| e.status.domains > 0) {
            return Err("Refreshed custom list was empty; keeping previous list.".into());
        }
        let status = CustomListStatus {
            id: id.to_owned(),
            url: url.to_owned(),
            domains,
            updated_at: now,
            content_hash,
            error: None,
        };
        let stored_index = if let Some(dir) = self.dir.clone() {
            let status_c = status.clone();
            let id_c = id.to_owned();
            tokio::task::spawn_blocking(move || match persist_entry(&dir, &status_c, &index) {
                Ok(()) => MultiIndex::open(&dir.join(format!("{id_c}.wdnm"))).unwrap_or(index),
                Err(e) => {
                    warn!("custom list {id_c}: failed to write cache: {e}");
                    index
                }
            })
            .await
            .map_err(|_| "Failed to persist custom list.".to_owned())?
        } else {
            index
        };
        let new_bytes = stored_index.as_bytes().len();
        let old_bytes = self.entries.get(id).map_or(0, |e| e.byte_size);
        let current_bytes = self.total_bytes();
        if current_bytes.saturating_sub(old_bytes).saturating_add(new_bytes) > MAX_GLOBAL_CUSTOM_LIST_BYTES {
            return Err("Server custom list memory capacity reached. Try again later.".into());
        }
        self.entries.insert(
            id.to_owned(),
            Arc::new(CachedList { index: Arc::new(stored_index), byte_size: new_bytes, status: status.clone() }),
        );
        Ok(status)
    }

    /// Refreshes any referenced custom list that is missing or stale (>24h),
    /// keeping the last good compiled index if a refresh fails.
    pub async fn refresh_and_gc(&self, lists: &[CustomList]) {
        let referenced: HashSet<String> = lists.iter().map(|c| c.id.clone()).collect();
        self.gc(&referenced);
        let now = now_secs();
        for cl in lists {
            let due = match self.entries.get(&cl.id) {
                Some(e) => now.saturating_sub(e.status.updated_at) >= REFRESH_INTERVAL_SECS || e.status.error.is_some(),
                None => true,
            };
            if !due {
                continue;
            }
            let _guard = self.acquire_inflight(&cl.id).await;
            let now = now_secs();
            let still_due = match self.entries.get(&cl.id) {
                Some(e) => now.saturating_sub(e.status.updated_at) >= REFRESH_INTERVAL_SECS || e.status.error.is_some(),
                None => true,
            };
            if !still_due {
                continue;
            }
            if let Err(err) = self.fetch_and_store(&cl.id, &cl.url).await {
                warn!("custom list {} refresh failed: {err}", cl.id);
                // Keep the previous working index in place, just annotate the status error.
                if let Some(existing) = self.entries.get(&cl.id).map(|e| e.clone()) {
                    let mut next_status = existing.status.clone();
                    next_status.error = Some(err);
                    self.entries.insert(
                        cl.id.clone(),
                        Arc::new(CachedList {
                            index: existing.index.clone(),
                            byte_size: existing.byte_size,
                            status: next_status,
                        }),
                    );
                }
            }
        }
    }
}
