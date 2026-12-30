//! The multi-list index: one memory-mappable file that says, for a name,
//! which of up to 64 lists block it and which allow it.
//!
//! Bit `i` is list `i`. A profile that selects a set of lists ANDs its mask
//! with the stored masks, so every list keeps its own exact bit. Nothing is
//! deduped across lists: a name on two lists is one entry with two bits.
//!
//! Layout (little endian; table entries are 16 bytes, so 8-byte aligned):
//!
//! ```text
//! header (80 bytes)
//!   0  magic "WDNM"
//!   4  version u32           VERSION
//!   8  generation u64
//!   16 created u64
//!   24 list_count u32        at most 64
//!   28 reserved u32 = 0
//!   32 block_count u64
//!   40 sub_count u64
//!   48 allow_count u64
//!   56 meta_len u64
//!   64 checksum u64          xxh3-64 of every byte from 80 to EOF
//!   72 reserved u64 = 0
//! block table   block_count x (hash u64, mask u64), sorted, unique hashes
//! sub table     sub_count x (hash u64, mask u64): `*.host` rules
//! allow table   allow_count x (hash u64, mask u64): `@@||host^` rules
//! meta          meta_len bytes of JSON: Vec<ListMeta>
//! ```
//!
//! Hashes are `snapshot::hash` (xxh3-64) of the normalized domain. Writers
//! replace the file by rename, so a mapping a reader holds stays valid.

use crate::domain::{suffixes, validate_ascii};
use crate::grammar::{parse_list_cow_into, RuleKind};
use crate::snapshot::{bucket_bits, bucket_of, hash};
use memmap2::Mmap;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::path::Path;
use xxhash_rust::xxh3::xxh3_64;

pub use crate::snapshot::write_atomically;

pub const MAGIC: &[u8; 4] = b"WDNM";
pub const VERSION: u32 = 1;
pub const MAX_LISTS: usize = 64;
const HEADER_LEN: usize = 80;
const ENTRY_LEN: usize = 16;
const BUCKET_THRESHOLD: usize = 1024;

/// Which selected lists block and allow a name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MatchMasks {
    pub allow: u64,
    pub block: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMeta {
    pub id: String,
    /// Accepted rules in the list, as the grammar counted them.
    pub domains: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultiBuildReport {
    pub generation: u64,
    pub lists: Vec<ListMeta>,
    pub block_entries: usize,
    pub sub_entries: usize,
    pub allow_entries: usize,
    pub bytes: usize,
    pub millis: u128,
}

enum Backing {
    Mapped(Mmap),
    Owned(Vec<u8>),
}

impl std::ops::Deref for Backing {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Backing::Mapped(m) => m,
            Backing::Owned(v) => v,
        }
    }
}

#[derive(Default)]
struct Table {
    at: usize,
    count: usize,
    bits: u32,
    starts: Vec<u32>,
}

/// An open multi-list index. Immutable, so lookups from many threads are safe.
pub struct MultiIndex {
    bytes: Backing,
    generation: u64,
    created: u64,
    lists: Vec<ListMeta>,
    block: Table,
    sub: Table,
    allow: Table,
}

/// Streaming builder for `MultiIndex` that stores flat `(hash, mask)` pairs
/// instead of `BTreeMap` nodes and sorts/merges them in place on `finish`.
#[derive(Default)]
pub struct MultiIndexBuilder {
    lists: Vec<ListMeta>,
    block: Vec<(u64, u64)>,
    sub: Vec<(u64, u64)>,
    allow: Vec<(u64, u64)>,
}

impl MultiIndexBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_list(&mut self, id: &str, text: &str) -> Result<(), String> {
        if self.lists.len() >= MAX_LISTS {
            return Err(format!("{} lists, an index holds at most {MAX_LISTS}", self.lists.len() + 1));
        }
        if self.lists.iter().any(|m| m.id == id) {
            return Err(format!("duplicate list id {id}"));
        }
        let bit = 1u64 << self.lists.len();
        let mut domains = 0u64;
        parse_list_cow_into(text, |domain, kind| {
            domains += 1;
            let table = match kind {
                RuleKind::Block => &mut self.block,
                RuleKind::BlockSubdomains => &mut self.sub,
                RuleKind::Allow => &mut self.allow,
            };
            table.push((hash(&domain), bit));
        });
        self.lists.push(ListMeta { id: id.to_string(), domains });
        Ok(())
    }

    pub fn finish(mut self, generation: u64, created: u64) -> Result<MultiIndex, String> {
        sort_merge(&mut self.block);
        sort_merge(&mut self.sub);
        sort_merge(&mut self.allow);
        MultiIndex::parse(Backing::Owned(encode_parts(
            generation,
            created,
            &self.lists,
            &self.block,
            &self.sub,
            &self.allow,
        )))
    }
}

fn sort_merge(entries: &mut Vec<(u64, u64)>) {
    entries.sort_unstable_by_key(|&(h, _)| h);
    let mut write = 0;
    for i in 0..entries.len() {
        let (h, m) = entries[i];
        if write > 0 && entries[write - 1].0 == h {
            entries[write - 1].1 |= m;
        } else {
            entries[write] = (h, m);
            write += 1;
        }
    }
    entries.truncate(write);
}

impl MultiIndex {
    /// An index with no lists. Every lookup matches nothing.
    pub fn empty() -> Self {
        MultiIndexBuilder::new().finish(0, 0).expect("an empty index is valid")
    }

    /// Builds an index from `(id, list text)` pairs. List `i` gets bit `i`.
    pub fn from_lists(generation: u64, created: u64, lists: &[(&str, &str)]) -> Result<Self, String> {
        if lists.len() > MAX_LISTS {
            return Err(format!("{} lists, an index holds at most {MAX_LISTS}", lists.len()));
        }
        let mut builder = MultiIndexBuilder::new();
        for (id, text) in lists {
            builder.add_list(id, text)?;
        }
        builder.finish(generation, created)
    }

    /// Validates and wraps bytes produced by `encode`.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        Self::parse(Backing::Owned(bytes))
    }

    /// Memory-maps an index file and validates it.
    pub fn open(path: &Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("cannot read index: {e}"))?;
        // Safety: writers replace the file by rename, never in place.
        let map = unsafe { Mmap::map(&file) }.map_err(|e| format!("cannot map index: {e}"))?;
        Self::parse(Backing::Mapped(map))
    }

    /// The whole index file, byte for byte.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The whole index file, byte for byte.
    pub fn encode(&self) -> Vec<u8> {
        self.bytes.to_vec()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn created(&self) -> u64 {
        self.created
    }

    pub fn lists(&self) -> &[ListMeta] {
        &self.lists
    }

    pub fn block_count(&self) -> usize {
        self.block.count
    }

    pub fn sub_count(&self) -> usize {
        self.sub.count
    }

    pub fn allow_count(&self) -> usize {
        self.allow.count
    }

    /// The build report for this index. `millis` is the build time, which the
    /// caller measures.
    pub fn report(&self, millis: u128) -> MultiBuildReport {
        MultiBuildReport {
            generation: self.generation,
            lists: self.lists.clone(),
            block_entries: self.block.count,
            sub_entries: self.sub.count,
            allow_entries: self.allow.count,
            bytes: self.bytes.len(),
            millis,
        }
    }

    /// The bits of the lists named in `ids`. Unknown ids add no bit.
    pub fn mask_for_ids(&self, ids: &[String]) -> u64 {
        self.lists
            .iter()
            .enumerate()
            .filter(|(_, m)| ids.contains(&m.id))
            .fold(0, |mask, (i, _)| mask | (1u64 << i))
    }

    /// The ids of the lists whose bits are set in `mask`, in list order.
    pub fn list_ids_for_mask(&self, mask: u64) -> Vec<&str> {
        self.lists
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1u64 << i) != 0)
            .map(|(_, m)| m.id.as_str())
            .collect()
    }

    /// Which selected lists block and allow `qname` and its parents. A name
    /// matches a `*.host` rule only below `host`. Case and a trailing dot are
    /// ignored, and names that aren't valid hostnames match nothing.
    pub fn lookup_masks(&self, qname: &str, selected_mask: u64) -> MatchMasks {
        let name = qname.strip_suffix('.').unwrap_or(qname);
        if selected_mask == 0 || name.is_empty() {
            return MatchMasks::default();
        }
        let lower;
        let name = if name.bytes().any(|c| c.is_ascii_uppercase()) {
            lower = name.to_ascii_lowercase();
            lower.as_str()
        } else {
            name
        };
        if validate_ascii(name).is_err() {
            return MatchMasks::default();
        }
        let b: &[u8] = &self.bytes;
        let mut out = MatchMasks::default();
        for (idx, suffix) in suffixes(name).enumerate() {
            let h = hash(suffix);
            out.allow |= table_mask(b, &self.allow, h) & selected_mask;
            out.block |= table_mask(b, &self.block, h) & selected_mask;
            if idx > 0 {
                out.block |= table_mask(b, &self.sub, h) & selected_mask;
            }
        }
        out
    }

    /// Checks every invariant `encode` guarantees, then wraps the bytes.
    fn parse(bytes: Backing) -> Result<Self, String> {
        let b: &[u8] = &bytes;
        if b.len() < HEADER_LEN {
            return Err("index is truncated".into());
        }
        if &b[0..4] != MAGIC {
            return Err("not a WDNM index".into());
        }
        let version = u32_at(b, 4);
        if version != VERSION {
            return Err(format!("index version {version} is not {VERSION}"));
        }
        let counts = [u64_at(b, 32), u64_at(b, 40), u64_at(b, 48)];
        let meta_len = u64_at(b, 56);
        let tables_len =
            counts.iter().try_fold(meta_len, |acc, n| acc.checked_add(n.checked_mul(ENTRY_LEN as u64)?));
        if tables_len.and_then(|t| t.checked_add(HEADER_LEN as u64)) != Some(b.len() as u64) {
            return Err("index length does not match its header".into());
        }
        if xxh3_64(&b[HEADER_LEN..]) != u64_at(b, 64) {
            return Err("index checksum does not match".into());
        }
        let list_count = u32_at(b, 24) as usize;
        if list_count > MAX_LISTS || u32_at(b, 28) != 0 || u64_at(b, 72) != 0 {
            return Err("index header is corrupt".into());
        }
        let valid = if list_count == MAX_LISTS { u64::MAX } else { (1u64 << list_count) - 1 };
        let mut tables: [Table; 3] = Default::default();
        let mut at = HEADER_LEN;
        for (table, count) in tables.iter_mut().zip(counts) {
            let count = count as usize;
            let (bits, mut starts) = if count >= BUCKET_THRESHOLD {
                let bits = bucket_bits(count);
                (bits, vec![0u32; (1usize << bits) + 1])
            } else {
                (0, Vec::new())
            };
            let mut next_bucket = 0usize;
            let mut prev_hash = 0u64;
            for i in 0..count {
                let entry = at + i * ENTRY_LEN;
                let h = u64_at(b, entry);
                if i > 0 && h <= prev_hash {
                    return Err("index table is not sorted".into());
                }
                prev_hash = h;
                if u64_at(b, entry + 8) & !valid != 0 {
                    return Err("index mask names a list that is not in the index".into());
                }
                if !starts.is_empty() {
                    let bkt = bucket_of(h, bits);
                    while next_bucket <= bkt {
                        starts[next_bucket] = i as u32;
                        next_bucket += 1;
                    }
                }
            }
            if !starts.is_empty() {
                starts[next_bucket..].fill(count as u32);
            }
            *table = Table { at, count, bits, starts };
            at += count * ENTRY_LEN;
        }
        let lists: Vec<ListMeta> =
            serde_json::from_slice(&b[at..]).map_err(|e| format!("index metadata: {e}"))?;
        if lists.len() != list_count {
            return Err("index metadata does not match its list count".into());
        }
        let [block, sub, allow] = tables;
        Ok(MultiIndex {
            generation: u64_at(b, 8),
            created: u64_at(b, 16),
            lists,
            block,
            sub,
            allow,
            bytes,
        })
    }
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// The mask stored for `h` in `table`, or 0. Uses the bucket directory when
/// present so large tables binary-search only a handful of entries.
fn table_mask(b: &[u8], table: &Table, h: u64) -> u64 {
    let (mut lo, mut hi) = if !table.starts.is_empty() {
        let bkt = bucket_of(h, table.bits);
        (table.starts[bkt] as usize, table.starts[bkt + 1] as usize)
    } else {
        (0usize, table.count)
    };
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let entry = table.at + mid * ENTRY_LEN;
        match u64_at(b, entry).cmp(&h) {
            std::cmp::Ordering::Equal => return u64_at(b, entry + 8),
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    0
}

fn encode_parts(
    generation: u64,
    created: u64,
    lists: &[ListMeta],
    block: &[(u64, u64)],
    sub: &[(u64, u64)],
    allow: &[(u64, u64)],
) -> Vec<u8> {
    let meta = serde_json::to_vec(lists).expect("list metadata serializes");
    let total = HEADER_LEN + (block.len() + sub.len() + allow.len()) * ENTRY_LEN + meta.len();
    let mut out = Vec::with_capacity(total);
    out.resize(HEADER_LEN, 0);
    for table in [block, sub, allow] {
        for &(hash, mask) in table {
            out.extend_from_slice(&hash.to_le_bytes());
            out.extend_from_slice(&mask.to_le_bytes());
        }
    }
    out.extend_from_slice(&meta);
    let checksum = xxh3_64(&out[HEADER_LEN..]);
    out[0..4].copy_from_slice(MAGIC);
    out[4..8].copy_from_slice(&VERSION.to_le_bytes());
    out[8..16].copy_from_slice(&generation.to_le_bytes());
    out[16..24].copy_from_slice(&created.to_le_bytes());
    out[24..28].copy_from_slice(&(lists.len() as u32).to_le_bytes());
    out[32..40].copy_from_slice(&(block.len() as u64).to_le_bytes());
    out[40..48].copy_from_slice(&(sub.len() as u64).to_le_bytes());
    out[48..56].copy_from_slice(&(allow.len() as u64).to_le_bytes());
    out[56..64].copy_from_slice(&(meta.len() as u64).to_le_bytes());
    out[64..72].copy_from_slice(&checksum.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADS: u64 = 1 << 0;
    const SOCIAL: u64 = 1 << 1;
    const NEWS: u64 = 1 << 2;

    fn fixture() -> MultiIndex {
        MultiIndex::from_lists(
            7,
            100,
            &[
                ("ads", "||ads.example.com^\n*.wild.net\n@@||ok.ads.com^\nshared.com\n"),
                ("social", "social.net\nshared.com\n"),
                ("news", "news.example.com\n"),
            ],
        )
        .unwrap()
    }

    fn reject(bytes: Vec<u8>) -> String {
        MultiIndex::from_bytes(bytes).err().expect("the index should be rejected")
    }

    /// Recomputes the checksum after a test edits the body.
    fn reseal(bytes: &mut [u8]) {
        let sum = xxh3_64(&bytes[HEADER_LEN..]);
        bytes[64..72].copy_from_slice(&sum.to_le_bytes());
    }

    #[test]
    fn each_list_keeps_its_own_bit() {
        let idx = fixture();
        assert_eq!(idx.lookup_masks("ads.example.com", ADS).block, ADS);
        assert_eq!(idx.lookup_masks("ads.example.com", SOCIAL).block, 0);
        assert_eq!(idx.lookup_masks("ads.example.com", ADS | SOCIAL).block, ADS);
        assert_eq!(idx.lookup_masks("social.net", ADS | SOCIAL).block, SOCIAL);
        assert_eq!(idx.lookup_masks("social.net", ADS).block, 0);
        // shared.com is on ads and social: one entry, two bits.
        assert_eq!(idx.lookup_masks("shared.com", ADS | SOCIAL).block, ADS | SOCIAL);
        assert_eq!(idx.lookup_masks("shared.com", SOCIAL).block, SOCIAL);
        assert_eq!(idx.lookup_masks("news.example.com", ADS | SOCIAL).block, 0);
        assert_eq!(idx.lookup_masks("news.example.com", NEWS).block, NEWS);
        assert_eq!(idx.lookup_masks("news.example.com", 0), MatchMasks::default());
    }

    #[test]
    fn subdomain_rules_skip_the_name_itself() {
        let idx = MultiIndex::from_lists(1, 1, &[("wild", "*.example.com\n")]).unwrap();
        assert_eq!(idx.lookup_masks("sub.example.com", 1).block, 1);
        assert_eq!(idx.lookup_masks("a.b.example.com.", 1).block, 1);
        assert_eq!(idx.lookup_masks("example.com", 1).block, 0);
        assert_eq!(idx.lookup_masks("notexample.com", 1).block, 0);
        assert_eq!(idx.sub_count(), 1);
        assert_eq!(idx.block_count(), 0);
    }

    #[test]
    fn allow_rules_set_only_their_own_list_bit() {
        let idx = MultiIndex::from_lists(
            1,
            1,
            &[("ads", "||ads.com^\n@@||ok.ads.com^\n"), ("plain", "ads.com\n")],
        )
        .unwrap();
        assert_eq!(idx.lookup_masks("img.ok.ads.com", 0b11), MatchMasks { allow: 0b01, block: 0b11 });
        assert_eq!(idx.lookup_masks("img.ok.ads.com", 0b10), MatchMasks { allow: 0, block: 0b10 });
        assert_eq!(idx.lookup_masks("ads.com", 0b01).allow, 0);
        assert_eq!(idx.lookup_masks("ok.ads.com", 0b10).allow, 0);
    }

    #[test]
    fn names_are_normalized_and_invalid_names_match_nothing() {
        let idx = fixture();
        assert_eq!(idx.lookup_masks("ADS.Example.COM.", ADS).block, ADS);
        assert_eq!(idx.lookup_masks("ads..example.com", ADS), MatchMasks::default());
        assert_eq!(idx.lookup_masks("", ADS), MatchMasks::default());
    }

    #[test]
    fn ids_and_masks_convert_both_ways() {
        let idx = fixture();
        assert_eq!(idx.mask_for_ids(&["ads".into(), "news".into()]), ADS | NEWS);
        assert_eq!(idx.mask_for_ids(&["missing".into()]), 0);
        assert_eq!(idx.list_ids_for_mask(SOCIAL | NEWS), vec!["social", "news"]);
        assert_eq!(idx.list_ids_for_mask(0), Vec::<&str>::new());
        // Bits past the last list name no list.
        assert!(idx.list_ids_for_mask(1u64 << 40).is_empty());
    }

    #[test]
    fn encode_write_open_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("multi.bin");
        let built = fixture();
        write_atomically(&path, &built.encode()).unwrap();
        let opened = MultiIndex::open(&path).unwrap();
        assert_eq!(opened.encode(), built.encode());
        assert_eq!((opened.generation(), opened.created()), (7, 100));
        assert_eq!(opened.lists(), built.lists());
        assert_eq!(opened.lists()[0], ListMeta { id: "ads".into(), domains: 4 });
        for name in ["ads.example.com", "x.wild.net", "img.ok.ads.com", "shared.com", "news.example.com", "social.net", "nothing.org"] {
            for mask in [0, ADS, SOCIAL, NEWS, ADS | SOCIAL, ADS | SOCIAL | NEWS] {
                assert_eq!(opened.lookup_masks(name, mask), built.lookup_masks(name, mask), "{name} {mask:b}");
            }
        }
    }

    #[test]
    fn rejects_corruption() {
        let good = fixture().encode();
        let mut magic = good.clone();
        magic[0] = b'X';
        assert!(reject(magic).contains("not a WDNM index"));
        let mut version = good.clone();
        version[4] = 2;
        assert!(reject(version).contains("version 2"));
        assert!(reject(good[..good.len() - 1].to_vec()).contains("length"));
        assert!(reject(good[..40].to_vec()).contains("truncated"));
        let mut flipped = good.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(reject(flipped).contains("checksum"));
        let mut mask_byte = good.clone();
        mask_byte[HEADER_LEN + 9] ^= 1;
        assert!(reject(mask_byte).contains("checksum"));
        let mut many = good.clone();
        many[24..28].copy_from_slice(&65u32.to_le_bytes());
        reseal(&mut many);
        assert!(reject(many).contains("header is corrupt"));
        assert!(MultiIndex::from_bytes(good).is_ok());
    }

    #[test]
    fn rejects_unsorted_table_even_with_valid_checksum() {
        let mut bytes = MultiIndex::from_lists(1, 1, &[("a", "a.com\nb.com\n")]).unwrap().encode();
        let mut entries = bytes[HEADER_LEN..HEADER_LEN + 2 * ENTRY_LEN].to_vec();
        entries.rotate_left(ENTRY_LEN);
        bytes[HEADER_LEN..HEADER_LEN + 2 * ENTRY_LEN].copy_from_slice(&entries);
        reseal(&mut bytes);
        assert!(reject(bytes).contains("not sorted"));
    }

    #[test]
    fn rejects_more_than_64_lists_and_duplicate_ids() {
        let owned: Vec<(String, &str)> = (0..65).map(|i| (format!("list{i}"), "a.com\n")).collect();
        let refs: Vec<(&str, &str)> = owned.iter().map(|(id, text)| (id.as_str(), *text)).collect();
        assert!(MultiIndex::from_lists(1, 1, &refs[..64]).is_ok());
        assert!(MultiIndex::from_lists(1, 1, &refs).err().unwrap().contains("at most 64"));
        let dup = [("a", "x.com\n"), ("a", "y.com\n")];
        assert!(MultiIndex::from_lists(1, 1, &dup).err().unwrap().contains("duplicate"));
    }

    #[test]
    fn empty_index_matches_nothing() {
        let idx = MultiIndex::empty();
        assert_eq!(idx.lookup_masks("ads.example.com", u64::MAX), MatchMasks::default());
        assert!(idx.lists().is_empty());
        assert_eq!(idx.block_count() + idx.sub_count() + idx.allow_count(), 0);
        assert_eq!(MultiIndex::from_bytes(idx.encode()).unwrap().encode(), idx.encode());
    }

    #[test]
    fn builder_matches_from_lists_across_overlapping_lists() {
        let mut b = MultiIndexBuilder::new();
        b.add_list("ads", "||ads.example.com^\nshared.com\n*.wild.net\n@@||ok.ads.com^\n").unwrap();
        b.add_list("social", "social.net\nshared.com\n").unwrap();
        let built = b.finish(7, 100).unwrap();
        let expected = MultiIndex::from_lists(
            7,
            100,
            &[
                ("ads", "||ads.example.com^\nshared.com\n*.wild.net\n@@||ok.ads.com^\n"),
                ("social", "social.net\nshared.com\n"),
            ],
        )
        .unwrap();
        assert_eq!(built.as_bytes(), expected.as_bytes());
    }

    #[test]
    fn bucketed_index_matches_exact_membership_and_wire_format() {
        let list_a: String = (0..1500).map(|i| format!("a{i}.example.com\n")).collect();
        let list_b: String = (500..2000).map(|i| format!("a{i}.example.com\n")).collect();
        let idx = MultiIndex::from_lists(1, 0, &[("a", &list_a), ("b", &list_b)]).unwrap();
        assert_eq!(idx.block_count(), 2000);
        assert!(!idx.block.starts.is_empty());
        assert_eq!(idx.as_bytes(), idx.encode().as_slice());

        for i in 0..2000 {
            let name = format!("a{i}.example.com");
            let expected = (if i < 1500 { ADS } else { 0 }) | (if i >= 500 { SOCIAL } else { 0 });
            assert_eq!(idx.lookup_masks(&name, ADS | SOCIAL).block, expected, "{name}");
        }
        for i in 0..500 {
            let name = format!("miss{i}.example.org");
            assert_eq!(idx.lookup_masks(&name, ADS | SOCIAL).block, 0, "{name}");
        }
    }
}
