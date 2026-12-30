//! The matcher snapshot: a memory-mappable file the app writes into the app
//! group and the extension maps.
//!
//! Layout (little endian, every section 8-byte aligned):
//!
//! ```text
//! header (64 bytes)
//!   0  magic "WDNSSNAP"
//!   8  format u32            FORMAT
//!   12 section_count u32
//!   16 generation u64        set by the app, only goes up
//!   24 created_unix u64
//!   32 checksum u64          xxh3-64 of every byte after the header
//!   40 body_len u64
//!   48 reserved [16]
//! section table: section_count x (kind u32, 0 u32, offset u64, len u64)
//! hash sections (BLOCK, BLOCK_SUBDOMAINS, ALLOW):
//!   count u64, bucket_bits u32, 0 u32,
//!   (2^bucket_bits + 1) x u32 bucket starts, padded to 8,
//!   count x u64 sorted xxh3-64 hashes of the names
//! RULES: count u32, then records (kind u8, app_len u16, domain_len u8, app, domain)
//! ```
//!
//! List entries are stored as 64-bit hashes. A name that isn't on a list
//! matches one by accident with probability about entries / 2^64 per
//! suffix probed (about 1e-13 at 2M entries). User, per-app and exception
//! rules are kept as exact strings.
//!
//! Writers replace the file with a rename, never in place, so a mapping the
//! extension holds stays valid until it lets go of it.

use crate::domain::{self, suffixes};
use crate::policy::{self, Signals, Swap, Verdict};
use crate::set::DomainSet;
use memmap2::Mmap;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use xxhash_rust::xxh3::xxh3_64;

pub const MAGIC: &[u8; 8] = b"WDNSSNAP";
pub const FORMAT: u32 = 1;
const HEADER_LEN: usize = 64;
const SECTION_ENTRY_LEN: usize = 24;

const SECTION_BLOCK: u32 = 1;
const SECTION_BLOCK_SUBDOMAINS: u32 = 2;
const SECTION_ALLOW: u32 = 3;
const SECTION_RULES: u32 = 4;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleRecord {
    UserBlock = 1,
    UserAllow = 2,
    AppBlock = 3,
    AppAllow = 4,
    AppAlwaysAllow = 5,
    Exception = 6,
}

/// User rules stored as exact strings. Domains are already normalized.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    pub user_block: Vec<String>,
    pub user_allow: Vec<String>,
    pub exceptions: Vec<String>,
    pub apps: Vec<AppRules>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppRules {
    /// The signing identifier the DNS proxy sees, e.g. `com.apple.Safari`.
    pub app: String,
    pub always_allow: bool,
    pub allow: Vec<String>,
    pub block: Vec<String>,
}

pub fn hash(name: &str) -> u64 {
    xxh3_64(name.as_bytes())
}

// MARK: - Writing

pub fn encode(set: &DomainSet, rules: &Rules, generation: u64, created_unix: u64) -> Vec<u8> {
    let block = sorted_hashes(&set.block);
    let block_subdomains = sorted_hashes(&set.block_subdomains);
    let allow = sorted_hashes(&set.allow);
    let records = collect_rules(rules);

    let layout = [
        (SECTION_BLOCK, hash_section_len(block.len())),
        (SECTION_BLOCK_SUBDOMAINS, hash_section_len(block_subdomains.len())),
        (SECTION_ALLOW, hash_section_len(allow.len())),
        (SECTION_RULES, rules_section_len(&records)),
    ];
    let table_len = layout.len() * SECTION_ENTRY_LEN;
    let body_len = table_len + layout.iter().map(|(_, len)| len).sum::<usize>();
    let total_len = HEADER_LEN + body_len;

    let mut out = Vec::with_capacity(total_len);
    out.resize(HEADER_LEN + table_len, 0);
    let mut offset = HEADER_LEN + table_len;
    for (index, (kind, len)) in layout.iter().enumerate() {
        let entry = HEADER_LEN + index * SECTION_ENTRY_LEN;
        out[entry..entry + 4].copy_from_slice(&kind.to_le_bytes());
        out[entry + 8..entry + 16].copy_from_slice(&(offset as u64).to_le_bytes());
        out[entry + 16..entry + 24].copy_from_slice(&(*len as u64).to_le_bytes());
        offset += len;
    }
    write_hash_section(&mut out, block);
    write_hash_section(&mut out, block_subdomains);
    write_hash_section(&mut out, allow);
    write_rules_section(&mut out, &records);
    debug_assert_eq!(out.len(), total_len);

    let checksum = xxh3_64(&out[HEADER_LEN..]);
    out[0..8].copy_from_slice(MAGIC);
    out[8..12].copy_from_slice(&FORMAT.to_le_bytes());
    out[12..16].copy_from_slice(&(layout.len() as u32).to_le_bytes());
    out[16..24].copy_from_slice(&generation.to_le_bytes());
    out[24..32].copy_from_slice(&created_unix.to_le_bytes());
    out[32..40].copy_from_slice(&checksum.to_le_bytes());
    out[40..48].copy_from_slice(&(body_len as u64).to_le_bytes());
    out
}

pub(crate) fn bucket_bits(count: usize) -> u32 {
    // About eight hashes per bucket.
    let bits = (usize::BITS - count.leading_zeros()).saturating_sub(3);
    bits.min(20)
}

fn sorted_hashes(names: &[String]) -> Vec<u64> {
    let mut hashes: Vec<u64> = names.iter().map(|n| hash(n)).collect();
    hashes.sort_unstable();
    hashes.dedup();
    hashes
}

fn hash_section_len(count: usize) -> usize {
    let bits = bucket_bits(count);
    let starts_len = ((1usize << bits) + 1) * 4;
    (16 + starts_len).next_multiple_of(8) + count * 8
}

fn write_hash_section(out: &mut Vec<u8>, hashes: Vec<u64>) {
    let bits = bucket_bits(hashes.len());
    let buckets = 1usize << bits;
    out.extend_from_slice(&(hashes.len() as u64).to_le_bytes());
    out.extend_from_slice(&bits.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    let mut cursor = 0usize;
    for bucket in 0..buckets {
        out.extend_from_slice(&(cursor as u32).to_le_bytes());
        while cursor < hashes.len() && bucket_of(hashes[cursor], bits) == bucket {
            cursor += 1;
        }
    }
    out.extend_from_slice(&(hashes.len() as u32).to_le_bytes());
    pad8(out);
    for h in hashes {
        out.extend_from_slice(&h.to_le_bytes());
    }
}

pub(crate) fn bucket_of(h: u64, bits: u32) -> usize {
    if bits == 0 {
        0
    } else {
        (h >> (64 - bits)) as usize
    }
}

fn collect_rules(rules: &Rules) -> Vec<(RuleRecord, &str, &str)> {
    let mut records: Vec<(RuleRecord, &str, &str)> = Vec::new();
    records.extend(rules.user_block.iter().map(|d| (RuleRecord::UserBlock, "", d.as_str())));
    records.extend(rules.user_allow.iter().map(|d| (RuleRecord::UserAllow, "", d.as_str())));
    records.extend(rules.exceptions.iter().map(|d| (RuleRecord::Exception, "", d.as_str())));
    for app in &rules.apps {
        if app.always_allow {
            records.push((RuleRecord::AppAlwaysAllow, &app.app, ""));
        }
        records.extend(app.allow.iter().map(|d| (RuleRecord::AppAllow, app.app.as_str(), d.as_str())));
        records.extend(app.block.iter().map(|d| (RuleRecord::AppBlock, app.app.as_str(), d.as_str())));
    }
    // Names over 255 bytes can't be domains; apps over 64 KiB can't be signing IDs.
    records.retain(|(_, app, domain)| app.len() <= u16::MAX as usize && domain.len() <= u8::MAX as usize);
    records
}

fn rules_section_len(records: &[(RuleRecord, &str, &str)]) -> usize {
    let raw = 4 + records.iter().map(|(_, app, domain)| 4 + app.len() + domain.len()).sum::<usize>();
    raw.next_multiple_of(8)
}

fn write_rules_section(out: &mut Vec<u8>, records: &[(RuleRecord, &str, &str)]) {
    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for &(kind, app, domain) in records {
        out.push(kind as u8);
        out.extend_from_slice(&(app.len() as u16).to_le_bytes());
        out.push(domain.len() as u8);
        out.extend_from_slice(app.as_bytes());
        out.extend_from_slice(domain.as_bytes());
    }
    pad8(out);
}

fn pad8(out: &mut Vec<u8>) {
    while out.len() % 8 != 0 {
        out.push(0);
    }
}

static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Writes `bytes` next to `path`, syncs it, then renames it over `path`.
pub fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("snapshot");
    let seq = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dir.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let res = (|| {
        let mut file = File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

// MARK: - Reading

#[derive(Debug, PartialEq, Eq)]
pub enum OpenError {
    Io(String),
    TooShort,
    BadMagic,
    Format(u32),
    Checksum,
    Corrupt(&'static str),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Io(e) => write!(f, "cannot read snapshot: {e}"),
            OpenError::TooShort => write!(f, "snapshot is truncated"),
            OpenError::BadMagic => write!(f, "not a wDNS snapshot"),
            OpenError::Format(v) => write!(f, "snapshot format {v} is not {FORMAT}"),
            OpenError::Checksum => write!(f, "snapshot checksum does not match"),
            OpenError::Corrupt(what) => write!(f, "snapshot is corrupt: {what}"),
        }
    }
}

enum Bytes {
    Mapped(Mmap),
    Owned(Vec<u8>),
}

impl std::ops::Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Bytes::Mapped(m) => m,
            Bytes::Owned(v) => v,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct HashSection {
    count: usize,
    bits: u32,
    starts: usize,
    hashes: usize,
}

#[derive(Default)]
struct AppIndex {
    always_allow: bool,
    allow: HashSet<String>,
    block: HashSet<String>,
}

/// An open snapshot. Immutable, so lookups from many threads are safe.
pub struct Snapshot {
    bytes: Bytes,
    pub generation: u64,
    pub created_unix: u64,
    block: HashSection,
    block_subdomains: HashSection,
    allow: HashSection,
    user_block: HashSet<String>,
    user_allow: HashSet<String>,
    exceptions: HashSet<String>,
    apps: HashMap<String, AppIndex>,
}

/// The header fields the swap rule reads, available even when the body is bad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub format: u32,
    pub generation: u64,
    pub checksum_ok: bool,
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

pub fn read_header(b: &[u8]) -> Result<Header, OpenError> {
    if b.len() < HEADER_LEN {
        return Err(OpenError::TooShort);
    }
    if &b[0..8] != MAGIC {
        return Err(OpenError::BadMagic);
    }
    let body_len = u64_at(b, 40) as usize;
    let checksum_ok =
        b.len() == HEADER_LEN + body_len && xxh3_64(&b[HEADER_LEN..]) == u64_at(b, 32);
    Ok(Header { format: u32_at(b, 8), generation: u64_at(b, 16), checksum_ok })
}

impl Snapshot {
    pub fn open(path: &Path) -> Result<Snapshot, OpenError> {
        let file = File::open(path).map_err(|e| OpenError::Io(e.to_string()))?;
        // Safety: writers replace the file by rename, never in place.
        let map = unsafe { Mmap::map(&file) }.map_err(|e| OpenError::Io(e.to_string()))?;
        Snapshot::from_bytes_inner(Bytes::Mapped(map))
    }

    pub fn from_vec(bytes: Vec<u8>) -> Result<Snapshot, OpenError> {
        Snapshot::from_bytes_inner(Bytes::Owned(bytes))
    }

    fn from_bytes_inner(bytes: Bytes) -> Result<Snapshot, OpenError> {
        let header = read_header(&bytes)?;
        Self::from_bytes_with_header(bytes, header)
    }

    fn from_bytes_with_header(bytes: Bytes, header: Header) -> Result<Snapshot, OpenError> {
        if header.format != FORMAT {
            return Err(OpenError::Format(header.format));
        }
        if !header.checksum_ok {
            return Err(OpenError::Checksum);
        }
        let b: &[u8] = &bytes;
        let count = u32_at(b, 12) as usize;
        let table_end = HEADER_LEN + count * SECTION_ENTRY_LEN;
        if table_end > b.len() {
            return Err(OpenError::Corrupt("section table"));
        }
        let mut snapshot = Snapshot {
            generation: header.generation,
            created_unix: u64_at(b, 24),
            block: HashSection::default(),
            block_subdomains: HashSection::default(),
            allow: HashSection::default(),
            user_block: HashSet::new(),
            user_allow: HashSet::new(),
            exceptions: HashSet::new(),
            apps: HashMap::new(),
            bytes: Bytes::Owned(Vec::new()),
        };
        for index in 0..count {
            let entry = HEADER_LEN + index * SECTION_ENTRY_LEN;
            let kind = u32_at(b, entry);
            let offset = u64_at(b, entry + 8) as usize;
            let len = u64_at(b, entry + 16) as usize;
            let end = offset.checked_add(len).ok_or(OpenError::Corrupt("section bounds"))?;
            if offset < table_end || end > b.len() {
                return Err(OpenError::Corrupt("section bounds"));
            }
            let section = &b[offset..end];
            match kind {
                SECTION_BLOCK => snapshot.block = parse_hash_section(section, offset)?,
                SECTION_BLOCK_SUBDOMAINS => {
                    snapshot.block_subdomains = parse_hash_section(section, offset)?
                }
                SECTION_ALLOW => snapshot.allow = parse_hash_section(section, offset)?,
                SECTION_RULES => snapshot.load_rules(section)?,
                _ => {} // Unknown sections are skipped, so readers tolerate additions.
            }
        }
        snapshot.bytes = bytes;
        Ok(snapshot)
    }

    fn load_rules(&mut self, s: &[u8]) -> Result<(), OpenError> {
        let bad = OpenError::Corrupt("rules");
        if s.len() < 4 {
            return Err(bad);
        }
        let count = u32_at(s, 0) as usize;
        let mut at = 4;
        for _ in 0..count {
            if at + 4 > s.len() {
                return Err(bad);
            }
            let kind = s[at];
            let app_len = u16::from_le_bytes([s[at + 1], s[at + 2]]) as usize;
            let dom_len = s[at + 3] as usize;
            at += 4;
            if at + app_len + dom_len > s.len() {
                return Err(bad);
            }
            let app = std::str::from_utf8(&s[at..at + app_len]).map_err(|_| OpenError::Corrupt("rules"))?;
            let domain = std::str::from_utf8(&s[at + app_len..at + app_len + dom_len])
                .map_err(|_| OpenError::Corrupt("rules"))?
                .to_string();
            at += app_len + dom_len;
            match kind {
                1 => drop(self.user_block.insert(domain)),
                2 => drop(self.user_allow.insert(domain)),
                6 => drop(self.exceptions.insert(domain)),
                3..=5 => {
                    let entry = self.apps.entry(app.to_string()).or_default();
                    match kind {
                        3 => drop(entry.block.insert(domain)),
                        4 => drop(entry.allow.insert(domain)),
                        _ => entry.always_allow = true,
                    }
                }
                _ => return Err(bad),
            }
        }
        Ok(())
    }

    pub fn block_count(&self) -> usize {
        self.block.count + self.block_subdomains.count
    }

    fn contains(&self, section: HashSection, h: u64) -> bool {
        if section.count == 0 {
            return false;
        }
        let b: &[u8] = &self.bytes;
        let bucket = bucket_of(h, section.bits);
        let mut lo = u32_at(b, section.starts + bucket * 4) as usize;
        let mut hi = u32_at(b, section.starts + (bucket + 1) * 4) as usize;
        while lo < hi {
            let mid = (lo + hi) / 2;
            let value = u64_at(b, section.hashes + mid * 8);
            match value.cmp(&h) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        false
    }

    /// Matches `app` using the same rule as Swift's `AppRule.covers`: exact
    /// signing identifier, helper suffix (`com.example.App.helper`), or Team ID
    /// prefix (`TEAMID.com.example.App`). Prefers the most specific rule.
    fn app_rules_for(&self, app: &str) -> Option<&AppIndex> {
        if app.is_empty() {
            return None;
        }
        if let Some(exact) = self.apps.get(app) {
            return Some(exact);
        }
        self.apps
            .iter()
            .filter(|(rule, _)| {
                !rule.is_empty()
                    && ((app.len() > rule.len()
                        && app.starts_with(rule.as_str())
                        && app.as_bytes()[rule.len()] == b'.')
                        || (app.len() > rule.len()
                            && app.ends_with(rule.as_str())
                            && app.as_bytes()[app.len() - rule.len() - 1] == b'.'))
            })
            .max_by_key(|(rule, _)| rule.len())
            .map(|(_, idx)| idx)
    }

    /// The matcher's facts about `qname` asked by `app`. `qname` may carry a
    /// trailing dot and any case; names that aren't valid hostnames match nothing.
    pub fn signals(&self, qname: &str, app: &str) -> Signals {
        let mut s = Signals::default();
        let name = qname.strip_suffix('.').unwrap_or(qname);
        let lower;
        let name = if name.bytes().any(|c| c.is_ascii_uppercase()) {
            lower = name.to_ascii_lowercase();
            lower.as_str()
        } else {
            name
        };
        if domain::validate_ascii(name).is_err() {
            return s;
        }
        let app_rules = self.app_rules_for(app);
        s.app_always_allow = app_rules.is_some_and(|a| a.always_allow);
        for (depth, suffix) in suffixes(name).enumerate() {
            let h = hash(suffix);
            s.list_block |= self.contains(self.block, h)
                || (depth > 0 && self.contains(self.block_subdomains, h));
            s.list_allow |= self.contains(self.allow, h);
            s.user_block |= self.user_block.contains(suffix);
            s.user_allow |= self.user_allow.contains(suffix);
            s.exception |= self.exceptions.contains(suffix);
            if let Some(a) = app_rules {
                s.app_allow |= a.allow.contains(suffix);
                s.app_block |= a.block.contains(suffix);
            }
        }
        s
    }

    pub fn lookup(&self, qname: &str, app: &str, enabled: bool, paused: bool) -> Verdict {
        let mut s = self.signals(qname, app);
        s.enabled = enabled;
        s.paused = paused;
        policy::decide(s)
    }
}

fn parse_hash_section(s: &[u8], base: usize) -> Result<HashSection, OpenError> {
    let bad = OpenError::Corrupt("hash section");
    if s.len() < 16 {
        return Err(bad);
    }
    let count = u64_at(s, 0) as usize;
    let bits = u32_at(s, 8);
    if bits > 32 {
        return Err(bad);
    }
    let starts_len = ((1usize << bits) + 1) * 4;
    let hashes_at = (16 + starts_len).next_multiple_of(8);
    if hashes_at + count * 8 != s.len() {
        return Err(bad);
    }
    // Each bucket start must be in order and within the hashes.
    let mut previous = 0u32;
    for i in 0..=(1usize << bits) {
        let start = u32_at(s, 16 + i * 4);
        if start < previous || start as usize > count {
            return Err(OpenError::Corrupt("hash buckets"));
        }
        previous = start;
    }
    if previous as usize != count {
        return Err(OpenError::Corrupt("hash buckets"));
    }
    Ok(HashSection { count, bits, starts: base + 16, hashes: base + hashes_at })
}

// MARK: - Swapping

/// What the extension holds: the active snapshot, replaced atomically.
/// Lookups clone an `Arc`, so a swap never waits for them and never frees a
/// snapshot one is still reading.
pub struct Matcher {
    active: RwLock<Option<Arc<Snapshot>>>,
    swap: Mutex<Swap>,
}

impl Default for Matcher {
    fn default() -> Matcher {
        Matcher { active: RwLock::new(None), swap: Mutex::new(Swap::new(FORMAT)) }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SwapOutcome {
    Swapped { generation: u64 },
    /// The candidate was valid but not newer.
    Stale { active: u64, candidate: u64 },
    Rejected(OpenError),
}

impl Matcher {
    pub fn new() -> Matcher {
        Matcher::default()
    }

    pub fn current(&self) -> Option<Arc<Snapshot>> {
        self.active.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn swap_to_path(&self, path: &Path) -> SwapOutcome {
        match std::fs::File::open(path)
            .and_then(|f| unsafe { Mmap::map(&f) })
            .map_err(|e| OpenError::Io(e.to_string()))
        {
            Ok(map) => self.swap_bytes(Bytes::Mapped(map)),
            Err(e) => SwapOutcome::Rejected(e),
        }
    }

    pub fn swap_to_vec(&self, bytes: Vec<u8>) -> SwapOutcome {
        self.swap_bytes(Bytes::Owned(bytes))
    }

    fn swap_bytes(&self, bytes: Bytes) -> SwapOutcome {
        let header = match read_header(&bytes) {
            Ok(h) => h,
            Err(e) => return SwapOutcome::Rejected(e),
        };
        let mut state = self.swap.lock().unwrap_or_else(|e| e.into_inner());
        if !state.accepts(header.format, header.generation, header.checksum_ok) {
            return if header.format != FORMAT {
                SwapOutcome::Rejected(OpenError::Format(header.format))
            } else if !header.checksum_ok {
                SwapOutcome::Rejected(OpenError::Checksum)
            } else {
                SwapOutcome::Stale { active: state.generation, candidate: header.generation }
            };
        }
        let snapshot = match Snapshot::from_bytes_with_header(bytes, header) {
            Ok(s) => s,
            Err(e) => return SwapOutcome::Rejected(e),
        };
        state.offer(header.format, header.generation, header.checksum_ok);
        *self.active.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(snapshot));
        SwapOutcome::Swapped { generation: header.generation }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grammar::parse_list;

    fn build(list: &str, rules: Rules, generation: u64) -> Vec<u8> {
        let set = DomainSet::from_rules(&parse_list(list).rules);
        encode(&set, &rules, generation, 0)
    }

    #[test]
    fn suffix_traversal_on_label_boundaries() {
        let snap = Snapshot::from_vec(build("example.com\n*.wild.net\n", Rules::default(), 1)).unwrap();
        let blocked = |q: &str| snap.lookup(q, "", true, false).is_block();
        assert!(blocked("example.com"));
        assert!(blocked("Ads.Example.COM."));
        assert!(blocked("a.b.c.d.e.f.g.h.i.j.k.example.com"));
        assert!(!blocked("notexample.com"));
        assert!(!blocked("example.com.evil"));
        assert!(!blocked("wild.net"));
        assert!(blocked("x.wild.net"));
        assert!(!blocked("bad..name"));
    }

    #[test]
    fn allow_overrides_block_and_user_rules_are_exact() {
        let rules = Rules {
            user_block: vec!["tracker.org".into()],
            user_allow: vec!["cdn.example.com".into()],
            exceptions: vec!["mesu.apple.com".into()],
            apps: vec![AppRules {
                app: "com.example.game".into(),
                always_allow: false,
                allow: vec!["ads.example.com".into()],
                block: vec!["telemetry.game.net".into()],
            }],
        };
        let snap = Snapshot::from_vec(build(
            "example.com\n@@||good.example.com^\napple.com\n",
            rules,
            1,
        ))
        .unwrap();
        let v = |q: &str, app: &str| snap.lookup(q, app, true, false);
        assert_eq!(v("x.example.com", ""), Verdict::BlockList);
        assert_eq!(v("good.example.com", ""), Verdict::PassListAllow);
        assert_eq!(v("img.cdn.example.com", ""), Verdict::PassUserAllow);
        assert_eq!(v("a.tracker.org", ""), Verdict::BlockUser);
        assert_eq!(v("mesu.apple.com", ""), Verdict::PassException);
        assert_eq!(v("www.apple.com", ""), Verdict::BlockList);
        assert_eq!(v("ads.example.com", "com.example.game"), Verdict::PassAppAllow);
        assert_eq!(v("ads.example.com", "com.other"), Verdict::BlockList);
        assert_eq!(v("telemetry.game.net", "com.example.game"), Verdict::BlockApp);
        assert_eq!(v("telemetry.game.net", "com.other"), Verdict::PassDefault);
        assert_eq!(snap.lookup("x.example.com", "", true, true), Verdict::PassPaused);
    }

    #[test]
    fn rejects_corruption_and_wrong_format() {
        let good = build("example.com\n", Rules::default(), 1);
        let mut flipped = good.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(matches!(Snapshot::from_vec(flipped), Err(OpenError::Checksum)));
        let mut format = good.clone();
        format[8] = 9;
        assert!(matches!(Snapshot::from_vec(format), Err(OpenError::Format(9))));
        assert!(matches!(Snapshot::from_vec(good[..40].to_vec()), Err(OpenError::TooShort)));
        assert!(matches!(Snapshot::from_vec(vec![0; 64]), Err(OpenError::BadMagic)));
    }

    #[test]
    fn swap_takes_only_newer_valid_snapshots() {
        let m = Matcher::new();
        assert!(m.current().is_none());
        assert_eq!(m.swap_to_vec(build("a.com\n", Rules::default(), 2)), SwapOutcome::Swapped { generation: 2 });
        assert_eq!(
            m.swap_to_vec(build("b.com\n", Rules::default(), 2)),
            SwapOutcome::Stale { active: 2, candidate: 2 }
        );
        let mut bad = build("b.com\n", Rules::default(), 3);
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(m.swap_to_vec(bad), SwapOutcome::Rejected(OpenError::Checksum));
        let held = m.current().unwrap();
        assert_eq!(m.swap_to_vec(build("b.com\n", Rules::default(), 3)), SwapOutcome::Swapped { generation: 3 });
        // A reader holding the old snapshot keeps a valid one.
        assert!(held.lookup("a.com", "", true, false).is_block());
        assert!(m.current().unwrap().lookup("b.com", "", true, false).is_block());
    }

    #[test]
    fn mapped_file_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snapshot.bin");
        write_atomically(&path, &build("example.com\n", Rules::default(), 7)).unwrap();
        let snap = Snapshot::open(&path).unwrap();
        assert_eq!(snap.generation, 7);
        assert!(snap.lookup("a.example.com", "", true, false).is_block());
    }

    #[test]
    fn encode_matches_v1_wire_format_byte_for_byte() {
        let empty = DomainSet::default();
        let empty_bytes = encode(&empty, &Rules::default(), 0, 0);
        let expected_len = HEADER_LEN + 4 * SECTION_ENTRY_LEN + 24 * 3 + 8;
        assert_eq!(empty_bytes.len(), expected_len);
        assert_eq!(&empty_bytes[0..8], MAGIC);
        assert_eq!(u32_at(&empty_bytes, 8), FORMAT);
        assert_eq!(u32_at(&empty_bytes, 12), 4);
        assert_eq!(u64_at(&empty_bytes, 40) as usize, expected_len - HEADER_LEN);
        assert_eq!(u64_at(&empty_bytes, 32), xxh3_64(&empty_bytes[HEADER_LEN..]));

        let set = DomainSet {
            block: (0..12).map(|i| format!("b{i}.example.com")).chain(["b0.example.com".into()]).collect(),
            block_subdomains: vec!["wild.net".into()],
            allow: vec!["ok.example.com".into(), "ok2.example.com".into()],
            ..Default::default()
        };
        let rules = Rules {
            user_block: vec!["u.org".into()],
            user_allow: vec!["a.org".into()],
            exceptions: vec!["e.org".into(), "x".repeat(256)],
            apps: vec![AppRules {
                app: "com.example.app".into(),
                always_allow: true,
                allow: vec!["good.net".into()],
                block: vec!["bad.net".into()],
            }],
        };
        let bytes = encode(&set, &rules, 42, 1234);
        let table_end = HEADER_LEN + 4 * SECTION_ENTRY_LEN;
        let b_off = u64_at(&bytes, HEADER_LEN + 8) as usize;
        let b_len = u64_at(&bytes, HEADER_LEN + 16) as usize;
        assert_eq!(b_off, table_end);
        // 12 unique hashes -> bits=1, 3 starts (12 B) padded to 16 B -> 16 + 16 + 96 = 128 B
        assert_eq!(b_len, 128);
        assert_eq!(u64_at(&bytes, b_off), 12);
        assert_eq!(u32_at(&bytes, b_off + 8), 1);
        assert_eq!(u32_at(&bytes, b_off + 28), 0); // pad8 zero bytes
        assert_eq!(bytes.len() % 8, 0);
        let snap = Snapshot::from_vec(bytes).unwrap();
        assert_eq!(snap.block_count(), 13);
        assert_eq!(snap.generation, 42);
        assert_eq!(snap.created_unix, 1234);
        assert!(snap.lookup("b11.example.com", "", true, false).is_block());
        assert!(snap.lookup("s.wild.net", "", true, false).is_block());
        assert_eq!(snap.lookup("ok.example.com", "", true, false), Verdict::PassListAllow);
        assert_eq!(snap.lookup("bad.net", "com.example.app", true, false), Verdict::PassAppAlwaysAllow);
        // Helper and Team ID prefixes match the same app rule; unrelated partial names do not.
        assert_eq!(snap.lookup("bad.net", "com.example.app.helper", true, false), Verdict::PassAppAlwaysAllow);
        assert_eq!(snap.lookup("bad.net", "TEAMID1234.com.example.app", true, false), Verdict::PassAppAlwaysAllow);
        assert_eq!(snap.lookup("bad.net", "com.example.app2", true, false), Verdict::PassDefault);
        assert_eq!(snap.lookup("bad.net", "other.com.example.app2", true, false), Verdict::PassDefault);
    }
}
