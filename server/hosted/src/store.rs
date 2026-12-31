//! Profiles and linked devices. SQLite is the source of truth. The DNS hot
//! path reads two in-memory maps (profile configs and IP-to-profile links)
//! and never touches the database.

mod links;
mod profiles;
mod replication;
#[cfg(test)]
mod tests;

pub use profiles::{CreatedProfile, CustomList, HotProfile, ProfileConfig, ProfileRecord, RewriteRule, UpstreamChoice};
use replication::Changes;
pub use replication::{Applied, Delta};

use crate::config::DEFAULT_LINK_TTL;
use crate::lock;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use dashmap::DashMap;
use rand::{Rng, RngCore};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Devices one profile can link at a time. Linking another evicts the oldest.
pub const MAX_LINKED_IPS: usize = 5;
const ID_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
const ID_LEN: usize = 12;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY,
    admin_hash BLOB NOT NULL,
    link_hash BLOB NOT NULL UNIQUE,
    config_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS linked_ips (
    ip TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS linked_ips_profile ON linked_ips(profile_id);
CREATE INDEX IF NOT EXISTS profiles_link_hash ON profiles(link_hash);
";

#[derive(Debug)]
pub enum StoreError {
    Db(rusqlite::Error),
    Json(serde_json::Error),
    NotFound,
    Conflict,
    Suspended,
    Corrupt(String),
}

pub type StoreResult<T> = Result<T, StoreError>;

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(e)
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Db(e) => write!(f, "database: {e}"),
            Self::Json(e) => write!(f, "profile config: {e}"),
            Self::NotFound => f.write_str("profile not found"),
            Self::Suspended => f.write_str("profile suspended"),
            Self::Conflict => f.write_str("ip address is already linked to another profile"),
            Self::Corrupt(what) => write!(f, "corrupt store: {what}"),
        }
    }
}

impl std::error::Error for StoreError {}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Link {
    id: String,
    linked_at: u64,
    last_seen: u64,
    #[serde(skip)]
    saved: u64,
}

impl Link {
    fn new(id: String, linked_at: u64, last_seen: u64) -> Self {
        Self { id, linked_at, last_seen, saved: last_seen }
    }

    fn same_link(&self, other: &Link) -> bool {
        self.id == other.id && self.linked_at == other.linked_at
    }
}

pub struct Store {
    conn: Mutex<Connection>,
    changes: Mutex<Changes>,
    configs: DashMap<String, Arc<HotProfile>>,
    linked: DashMap<IpAddr, Link>,
    link_ttl: AtomicU64,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> StoreResult<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> StoreResult<Self> {
        conn.busy_timeout(Duration::from_millis(5000))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "journal_size_limit", 67_108_864i64)?;
        conn.pragma_update(None, "trusted_schema", false)?;
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.execute_batch(SCHEMA)?;
        // updated_at already records the last explicit link. Keep it separate
        // from DNS activity so activity cannot change the eviction order.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let migrated: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('linked_ips') WHERE name='last_seen')",
            [],
            |r| r.get(0),
        )?;
        if !migrated {
            tx.execute_batch(
                "ALTER TABLE linked_ips ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0;
                 UPDATE linked_ips SET last_seen = updated_at;",
            )?;
        }
        let has_stats: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('profiles') WHERE name='total_queries')",
            [],
            |r| r.get(0),
        )?;
        if !has_stats {
            tx.execute_batch(
                "ALTER TABLE profiles ADD COLUMN total_queries INTEGER NOT NULL DEFAULT 0;
                 ALTER TABLE profiles ADD COLUMN total_blocked INTEGER NOT NULL DEFAULT 0;",
            )?;
        }
        let has_stats_since: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('profiles') WHERE name='stats_since')",
            [],
            |r| r.get(0),
        )?;
        if !has_stats_since {
            tx.execute_batch(
                "ALTER TABLE profiles ADD COLUMN stats_since INTEGER NOT NULL DEFAULT 0;
                 UPDATE profiles SET stats_since = CAST(strftime('%s', 'now') AS INTEGER) WHERE stats_since = 0;",
            )?;
        }
        tx.commit()?;
        let store = Self {
            conn: Mutex::new(conn),
            changes: Mutex::new(Changes::new()),
            configs: DashMap::new(),
            linked: DashMap::new(),
            link_ttl: AtomicU64::new(DEFAULT_LINK_TTL),
        };
        store.reload_from_db()?;
        Ok(store)
    }

    /// Reloads all profiles and linked IPs from SQLite into the in-memory hot
    /// maps, on `SIGHUP`, for a `profiles.db` changed by hand. On any error, the previous in-memory maps stay untouched.
    pub fn reload_from_db(&self) -> StoreResult<()> {
        let conn = lock(&self.conn);
        let mut next_configs = HashMap::new();
        {
            let mut stmt = conn.prepare("SELECT id, config_json FROM profiles")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (id, json) = row?;
                let hot = Arc::new(HotProfile::with_id(&id, serde_json::from_str(&json)?));
                next_configs.insert(id, hot);
            }
        }
        let mut next_linked = HashMap::new();
        {
            let mut stmt =
                conn.prepare("SELECT ip, profile_id, updated_at, MAX(updated_at, last_seen) FROM linked_ips")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, Link::new(r.get(1)?, r.get(2)?, r.get(3)?))))?;
            for row in rows {
                let (ip, link) = row?;
                next_linked.insert(parse_ip(&ip)?, link);
            }
        }
        self.configs.retain(|id, _| next_configs.contains_key(id));
        for (id, hot) in next_configs {
            self.configs.insert(id, hot);
        }
        self.linked.retain(|ip, _| next_linked.contains_key(ip));
        for (ip, link) in next_linked {
            self.install_link(ip, link);
        }
        *lock(&self.changes) = Changes::new();
        Ok(())
    }
}

/// True for the 6-to-12 character lowercase alphanumeric ids profiles use.
pub fn is_valid_profile_id(id: &str) -> bool {
    (6..=12).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn profile_exists(conn: &Connection, id: &str) -> StoreResult<bool> {
    Ok(conn.query_row("SELECT 1 FROM profiles WHERE id = ?1", [id], |_| Ok(())).optional()?.is_some())
}

fn linked_ips_of(conn: &Connection, id: &str) -> StoreResult<Vec<IpAddr>> {
    let mut stmt = conn.prepare("SELECT ip FROM linked_ips WHERE profile_id = ?1 ORDER BY rowid")?;
    let ips: StoreResult<Vec<IpAddr>> =
        stmt.query_map([id], |r| r.get::<_, String>(0))?.map(|ip| parse_ip(&ip?)).collect();
    ips
}

fn parse_ip(text: &str) -> StoreResult<IpAddr> {
    text.parse().map_err(|_| StoreError::Corrupt(format!("linked ip {text:?}")))
}

fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= std::hint::black_box(*x) ^ std::hint::black_box(*y);
    }
    diff == 0
}

/// Deterministic ULA-shaped key derived from a profile ID for per-profile rate limiting.
pub(crate) fn profile_key(profile_id: &str) -> IpAddr {
    let digest = Sha256::digest(profile_id.as_bytes());
    let mut b = [0u8; 16];
    b[0] = 0xfd;
    b[1..].copy_from_slice(&digest[..15]);
    IpAddr::from(b)
}

fn new_profile_id() -> String {
    let mut rng = rand::thread_rng();
    (0..ID_LEN).map(|_| ID_ALPHABET[rng.gen_range(0..ID_ALPHABET.len())] as char).collect()
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
