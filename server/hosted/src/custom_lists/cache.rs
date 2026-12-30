//! Install compiled lists, restore the disk cache and evict unreferenced entries.

use super::{custom_list_id, CachedList, CustomListManager, CustomListStatus, REFRESH_INTERVAL_SECS};
use crate::store::{now_secs, CustomList};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use wdns_core::multi::{write_atomically, MultiIndex};

impl CustomListManager {
    /// True when this version of the list is loaded, or can be from disk (a replica after a restart).
    pub fn has_version(&self, status: &CustomListStatus) -> bool {
        let same_content = |have: &CustomListStatus| {
            if !have.content_hash.is_empty() && !status.content_hash.is_empty() {
                have.content_hash == status.content_hash
            } else {
                have.updated_at == status.updated_at
            }
        };
        if let Some(entry) = self.entries.get(&status.id) {
            return same_content(&entry.status);
        }
        let Some((stored, index)) = self.dir.as_deref().and_then(|dir| read_entry(dir, &status.id)) else {
            return false;
        };
        if !same_content(&stored) {
            return false;
        }
        self.insert(status.clone(), index);
        true
    }

    /// Updates what the portal shows about a list, not the list.
    pub fn set_status(&self, status: &CustomListStatus) {
        let Some(index) = self.get_index(&status.id) else { return };
        if self.status(&status.id).as_ref() != Some(status) {
            let byte_size = index.as_bytes().len();
            self.entries.insert(status.id.clone(), Arc::new(CachedList { index, byte_size, status: status.clone() }));
        }
    }

    fn insert(&self, status: CustomListStatus, index: MultiIndex) {
        let byte_size = index.as_bytes().len();
        self.entries.insert(status.id.clone(), Arc::new(CachedList { index: Arc::new(index), byte_size, status }));
    }

    /// Takes a list the primary compiled. A replica never fetches a list itself, so all nodes block the same names.
    pub fn install(&self, status: CustomListStatus, bytes: Vec<u8>) -> Result<(), String> {
        // The id becomes a file name.
        if custom_list_id(&status.url) != status.id {
            return Err("the list's id doesn't match its URL".into());
        }
        let index = MultiIndex::from_bytes(bytes)?;
        let index = match &self.dir {
            Some(dir) => {
                persist_entry(dir, &status, &index)?;
                MultiIndex::open(&dir.join(format!("{}.wdnm", status.id)))?
            }
            None => index,
        };
        self.insert(status, index);
        Ok(())
    }

    /// Loads cached `.wdnm` + `.json` files on startup for all referenced lists.
    /// Returns any referenced lists that were missing on disk or older than 24h.
    pub fn load_from_disk(&self, lists: &[CustomList]) -> Vec<CustomList> {
        let mut needs_fetch = Vec::new();
        let now = now_secs();
        for cl in lists {
            let loaded = self.dir.as_deref().and_then(|dir| read_entry(dir, &cl.id));
            match loaded {
                Some((status, index)) => {
                    let byte_size = index.as_bytes().len();
                    let stale = now.saturating_sub(status.updated_at) >= REFRESH_INTERVAL_SECS;
                    self.entries
                        .insert(cl.id.clone(), Arc::new(CachedList { index: Arc::new(index), byte_size, status }));
                    if stale {
                        needs_fetch.push(cl.clone());
                    }
                }
                None => needs_fetch.push(cl.clone()),
            }
        }
        needs_fetch
    }

    /// Evicts unreferenced custom lists from memory and disk.
    pub fn gc(&self, referenced_ids: &HashSet<String>) {
        let stale_ids: Vec<String> =
            self.entries.iter().filter(|e| !referenced_ids.contains(e.key())).map(|e| e.key().clone()).collect();
        for id in stale_ids {
            self.entries.remove(&id);
            self.inflight.remove(&id);
            if let Some(dir) = &self.dir {
                let _ = std::fs::remove_file(dir.join(format!("{id}.wdnm")));
                let _ = std::fs::remove_file(dir.join(format!("{id}.json")));
            }
        }
        if let Some(dir) = &self.dir {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for entry in rd.flatten() {
                    let name = entry.file_name();
                    let Some(s) = name.to_str() else { continue };
                    let id = s.strip_suffix(".wdnm").or_else(|| s.strip_suffix(".json"));
                    if let Some(id) = id {
                        if !referenced_ids.contains(id) {
                            let _ = std::fs::remove_file(entry.path());
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn persist_entry(dir: &Path, status: &CustomListStatus, index: &MultiIndex) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    write_atomically(&dir.join(format!("{}.wdnm", status.id)), index.as_bytes()).map_err(|e| e.to_string())?;
    let meta = serde_json::to_vec(status).map_err(|e| e.to_string())?;
    write_atomically(&dir.join(format!("{}.json", status.id)), &meta).map_err(|e| e.to_string())?;
    Ok(())
}

fn read_entry(dir: &Path, id: &str) -> Option<(CustomListStatus, MultiIndex)> {
    let meta_bytes = std::fs::read(dir.join(format!("{id}.json"))).ok()?;
    let status: CustomListStatus = serde_json::from_slice(&meta_bytes).ok()?;
    let index = MultiIndex::open(&dir.join(format!("{id}.wdnm"))).ok()?;
    Some((status, index))
}
