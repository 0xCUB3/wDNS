//! Bounded, sharded cache of DNS responses. Entries are keyed by question and
//! aged on read: a hit returns the stored wire bytes with the transaction ID
//! replaced and every record TTL reduced by the time already spent in cache.

use crate::store::UpstreamChoice;
use crate::{read_lock, write_lock};
use std::borrow::Cow;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

const SHARDS: usize = 64;
const MIN_TTL: u32 = 10;
const MAX_TTL: u32 = 3600;
/// NXDOMAIN and empty answers are cached at most this long.
const NEGATIVE_TTL: u32 = 60;
const TYPE_OPT: u16 = 41;
const EDNS_OPT_PADDING: u16 = 12;
const EDNS_OPT_EDE: u16 = 15;
const RCODE_NXDOMAIN: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    qname: String,
    qtype: u16,
    qclass: u16,
    upstream: UpstreamChoice,
    do_bit: bool,
    cd_bit: bool,
}

impl CacheKey {
    pub fn new(qname: &str, qtype: u16, qclass: u16, upstream: UpstreamChoice, do_bit: bool, cd_bit: bool) -> Self {
        let qname = if qname.bytes().any(|b| b.is_ascii_uppercase()) {
            qname.to_ascii_lowercase()
        } else {
            qname.to_owned()
        };
        Self { qname, qtype, qclass, upstream, do_bit, cd_bit }
    }
}

type Key = CacheKey;

struct Entry {
    wire: Vec<u8>,
    ttl_offsets: Box<[u16]>,
    stored_at: Instant,
    ttl_secs: u32,
    q_end: u16,
}

impl Entry {
    fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.stored_at) >= Duration::from_secs(u64::from(self.ttl_secs))
    }
}

/// Remove all ECS options before forwarding. Equal-length zero padding (RFC
/// 7830) preserves compression offsets in later records, flags and other
/// options. Never forward a packet whose record boundaries cannot be verified.
pub(crate) fn without_client_subnet(query: &[u8], question_end: usize) -> Option<Cow<'_, [u8]>> {
    if be16(query, 4)? != 1 {
        return None;
    }
    let mut wire = Cow::Borrowed(query);
    let mut at = question_end;
    let records = usize::from(be16(query, 6)?) + usize::from(be16(query, 8)?) + usize::from(be16(query, 10)?);
    for _ in 0..records {
        let header = skip_name(query, at)?;
        let kind = be16(query, header)?;
        at = header + 10;
        let end = at + usize::from(be16(query, header + 8)?);
        if end > query.len() {
            return None;
        }
        if kind == TYPE_OPT {
            while at < end {
                let code = be16(query, at)?;
                let next = at + 4 + usize::from(be16(query, at + 2)?);
                if next > end {
                    return None;
                }
                if code == 8 {
                    let bytes = wire.to_mut();
                    bytes[at..at + 2].copy_from_slice(&12u16.to_be_bytes());
                    bytes[at + 4..next].fill(0);
                }
                at = next;
            }
        }
        at = end;
    }
    (at == query.len()).then_some(wire)
}

/// False when a query uses a non-zero opcode, non-empty answer/authority
/// sections, multiple questions, or non-standard EDNS/additional records that
/// make shared response caching unsafe.
pub fn is_cacheable_query(query: &[u8]) -> bool {
    if query.len() < 12 {
        return false;
    }
    let opcode = (query[2] >> 3) & 0x0f;
    if opcode != 0 || be16(query, 4) != Some(1) || be16(query, 6) != Some(0) || be16(query, 8) != Some(0) {
        return false;
    }
    let Some(arcount) = be16(query, 10) else {
        return false;
    };
    if arcount == 0 {
        return true;
    }
    let Some(mut at) = skip_name(query, 12).map(|e| e + 4) else {
        return false;
    };
    for _ in 0..arcount {
        let Some(next) = skip_name(query, at) else {
            return false;
        };
        let (Some(rtype), Some(rdlen)) = (be16(query, next), be16(query, next + 8)) else {
            return false;
        };
        if rtype != TYPE_OPT {
            return false;
        }
        let mut opt_at = next + 10;
        let opt_end = opt_at + rdlen as usize;
        if opt_end > query.len() {
            return false;
        }
        // Apple mDNSResponder attaches RFC 7830 Padding (12) and RFC 8914 EDE (15)
        // to every DoH/DoT query; without_client_subnet also scrubs ECS (8) to 12.
        while opt_at < opt_end {
            let (Some(code), Some(olen)) = (be16(query, opt_at), be16(query, opt_at + 2)) else {
                return false;
            };
            let opt_next = opt_at + 4 + olen as usize;
            if opt_next > opt_end || !matches!(code, EDNS_OPT_PADDING | EDNS_OPT_EDE) {
                return false;
            }
            opt_at = opt_next;
        }
        at = opt_end;
    }
    true
}

pub struct DnsCache {
    shards: Vec<RwLock<HashMap<Key, Entry>>>,
    shard_cap: usize,
}

impl DnsCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| RwLock::new(HashMap::new())).collect(),
            shard_cap: (max_entries / SHARDS).max(1),
        }
    }

    /// The cached response for the question, with `txid`, 0x20 question casing
    /// (when `query_q` is provided), and TTLs aged to now.
    pub fn get_key(&self, key: &CacheKey, txid: u16, query_q: Option<&[u8]>) -> Option<Vec<u8>> {
        let now = Instant::now();
        let shard = self.read_shard(key);
        let entry = shard.get(key)?;
        let elapsed_dur = now.saturating_duration_since(entry.stored_at);
        if elapsed_dur >= Duration::from_secs(u64::from(entry.ttl_secs)) {
            return None;
        }
        let elapsed = elapsed_dur.as_secs() as u32;
        let mut wire = entry.wire.clone();
        wire[0..2].copy_from_slice(&txid.to_be_bytes());
        // Preserve caller's 0x20 question casing when the wire question spans match.
        if let Some(qq) = query_q {
            let end = entry.q_end as usize;
            if end == 12 + qq.len() {
                wire[12..end].copy_from_slice(qq);
            }
        }
        for &off in &entry.ttl_offsets {
            let at = off as usize;
            let ttl = u32::from_be_bytes([wire[at], wire[at + 1], wire[at + 2], wire[at + 3]]);
            put_be32(&mut wire, at, ttl.saturating_sub(elapsed).max(1));
        }
        Some(wire)
    }

    pub fn get(&self, qname: &str, qtype: u16, qclass: u16, upstream: UpstreamChoice, txid: u16) -> Option<Vec<u8>> {
        self.get_key(&CacheKey::new(qname, qtype, qclass, upstream, false, false), txid, None)
    }

    /// Caches a NOERROR or NXDOMAIN response. Truncated and other responses are skipped.
    pub fn put(&self, qname: &str, qtype: u16, qclass: u16, upstream: UpstreamChoice, wire: &[u8]) {
        self.put_key(CacheKey::new(qname, qtype, qclass, upstream, false, false), wire);
    }

    pub fn put_key(&self, key: CacheKey, wire: &[u8]) {
        if wire.len() < 12 {
            return;
        }
        let opcode = (wire[2] >> 3) & 0x0f;
        let rcode = wire[3] & 0x0f;
        let truncated = wire[2] & 0x02 != 0;
        if opcode != 0 || be16(wire, 4) != Some(1) || truncated || (rcode != 0 && rcode != RCODE_NXDOMAIN) {
            return;
        }
        let Some((q_end, min_ttl, ttl_offsets)) = parse_cache_meta(wire) else {
            return;
        };
        if min_ttl == Some(0) {
            return;
        }
        let answers = be16(wire, 6);
        let mut ttl = min_ttl.unwrap_or(MAX_TTL);
        if rcode == RCODE_NXDOMAIN || answers == Some(0) {
            ttl = ttl.min(NEGATIVE_TTL);
        }
        let ttl = ttl.clamp(MIN_TTL, MAX_TTL);
        // Clients must not hold a record past our expiry, so cap the stored TTLs too.
        let mut stored = wire.to_vec();
        for &off in &ttl_offsets {
            let at = off as usize;
            let current = u32::from_be_bytes([stored[at], stored[at + 1], stored[at + 2], stored[at + 3]]);
            if current > ttl {
                put_be32(&mut stored, at, ttl);
            }
        }

        let now = Instant::now();
        let mut shard = self.write_shard(&key);
        if !shard.contains_key(&key) && shard.len() >= self.shard_cap {
            self.make_room(&mut shard, now);
        }
        shard.insert(
            key,
            Entry { wire: stored, ttl_offsets, stored_at: now, ttl_secs: ttl, q_end },
        );
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| read_lock(s).len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn shard_index(key: &Key) -> usize {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        hasher.finish() as usize % SHARDS
    }

    fn read_shard(&self, key: &Key) -> RwLockReadGuard<'_, HashMap<Key, Entry>> {
        read_lock(&self.shards[Self::shard_index(key)])
    }

    fn write_shard(&self, key: &Key) -> RwLockWriteGuard<'_, HashMap<Key, Entry>> {
        write_lock(&self.shards[Self::shard_index(key)])
    }

    /// Drops expired entries, then the oldest ones, so the shard keeps room
    /// for the insert and does not sweep again on the next few.
    fn make_room(&self, shard: &mut HashMap<Key, Entry>, now: Instant) {
        shard.retain(|_, e| !e.is_expired(now));
        if shard.len() < self.shard_cap {
            return;
        }
        let target = (self.shard_cap - self.shard_cap / 8).min(self.shard_cap - 1);
        let drop_count = shard.len() - target;
        let mut times: Vec<Instant> = shard.values().map(|e| e.stored_at).collect();
        let cutoff = *times.select_nth_unstable(drop_count - 1).1;
        let mut dropped = 0usize;
        shard.retain(|_, e| {
            if e.stored_at < cutoff {
                dropped += 1;
                false
            } else {
                true
            }
        });
        if dropped < drop_count {
            let mut remaining = drop_count - dropped;
            shard.retain(|_, e| {
                if remaining > 0 && e.stored_at == cutoff {
                    remaining -= 1;
                    false
                } else {
                    true
                }
            });
        }
    }
}

/// Walks the single question and resource records once, returning the question
/// end offset, the minimum answer/authority TTL, and all non-OPT TTL offsets.
fn parse_cache_meta(msg: &[u8]) -> Option<(u16, Option<u32>, Box<[u16]>)> {
    let q_end = skip_name(msg, 12)? + 4;
    if q_end > msg.len() {
        return None;
    }
    let q_end_u16 = u16::try_from(q_end).ok()?;
    let counts = [be16(msg, 6)?, be16(msg, 8)?, be16(msg, 10)?];
    let mut at = q_end;
    let mut min_ttl: Option<u32> = None;
    let mut ttl_offsets = Vec::new();
    for (section, count) in counts.iter().enumerate() {
        for _ in 0..*count {
            at = skip_name(msg, at)?;
            let rtype = be16(msg, at)?;
            let ttl_at = at + 4;
            let ttl = be32(msg, ttl_at)?;
            let rdlength = be16(msg, at + 8)? as usize;
            at += 10 + rdlength;
            if at > msg.len() {
                return None;
            }
            if rtype != TYPE_OPT {
                if section < 2 {
                    min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
                }
                ttl_offsets.push(u16::try_from(ttl_at).ok()?);
            }
        }
    }
    Some((q_end_u16, min_ttl, ttl_offsets.into_boxed_slice()))
}

/// The offset just past the name at `at`, which may end in a pointer.
fn skip_name(msg: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *msg.get(at)?;
        match len {
            0 => return Some(at + 1),
            l if l & 0xc0 == 0xc0 => return (at + 2 <= msg.len()).then_some(at + 2),
            l if l > 63 => return None,
            l => at += 1 + l as usize,
        }
    }
}

fn be16(msg: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(msg.get(at..at + 2)?.try_into().ok()?))
}

fn be32(msg: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(msg.get(at..at + 4)?.try_into().ok()?))
}

fn put_be32(msg: &mut [u8], at: usize, value: u32) {
    msg[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use wdns_core::dns::query;

    const ANY_UPSTREAM: UpstreamChoice = UpstreamChoice::Cloudflare;

    /// A response to `query(7, name, A)` with `rcode`, one A record per entry
    /// of `answer_ttls`, and an optional SOA in the authority section.
    fn response(name: &str, rcode: u8, answer_ttls: &[u32], soa_ttl: Option<u32>) -> Vec<u8> {
        let mut m = query(7, name, 1);
        m[2] |= 0x80;
        m[3] |= rcode;
        m[7] = answer_ttls.len() as u8;
        if soa_ttl.is_some() {
            m[9] = 1;
        }
        for ttl in answer_ttls {
            m.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
            m.extend_from_slice(&ttl.to_be_bytes());
            m.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
        }
        if let Some(ttl) = soa_ttl {
            m.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1]);
            m.extend_from_slice(&ttl.to_be_bytes());
            m.extend_from_slice(&[0, 0]);
        }
        m
    }

    /// The TTL of the first record after the question (an answer, or the
    /// authority SOA when there are no answers).
    fn first_ttl(wire: &[u8], qname: &str) -> u32 {
        let at = query(0, qname, 1).len() + 6;
        u32::from_be_bytes(wire[at..at + 4].try_into().unwrap())
    }

    /// Pretends the entry was stored `secs` seconds ago.
    fn age(cache: &DnsCache, qname: &str, upstream: UpstreamChoice, secs: u64) {
        let key = Key::new(qname, 1, 1, upstream, false, false);
        let mut shard = cache.write_shard(&key);
        shard.get_mut(&key).unwrap().stored_at -= Duration::from_secs(secs);
    }

    /// Pretends the entry's lifetime is over.
    fn expire(cache: &DnsCache, qname: &str, upstream: UpstreamChoice) {
        let key = Key::new(qname, 1, 1, upstream, false, false);
        let mut shard = cache.write_shard(&key);
        let entry = shard.get_mut(&key).unwrap();
        entry.stored_at -= Duration::from_secs(u64::from(entry.ttl_secs) + 1);
    }

    #[test]
    fn hit_rewrites_txid_and_counts_ttl_down() {
        let cache = DnsCache::new(1600);
        cache.put("Example.com", 1, 1, ANY_UPSTREAM, &response("example.com", 0, &[300], None));

        let hit = cache.get("EXAMPLE.com", 1, 1, ANY_UPSTREAM, 0xbeef).unwrap();
        assert_eq!(&hit[0..2], &[0xbe, 0xef]);
        assert_eq!(first_ttl(&hit, "example.com"), 300);

        age(&cache, "example.com", ANY_UPSTREAM, 100);
        let aged = cache.get("example.com", 1, 1, ANY_UPSTREAM, 1).unwrap();
        assert_eq!(first_ttl(&aged, "example.com"), 200);

        assert!(cache.get("example.com", 1, 1, UpstreamChoice::Quad9, 1).is_none(), "upstream is part of the key");
        assert!(cache.get("example.com", 28, 1, ANY_UPSTREAM, 1).is_none(), "qtype is part of the key");
    }

    #[test]
    fn ttl_zero_is_not_cached_and_entries_expire() {
        let cache = DnsCache::new(1600);
        cache.put("zero.com", 1, 1, ANY_UPSTREAM, &response("zero.com", 0, &[0], None));
        assert!(cache.get("zero.com", 1, 1, ANY_UPSTREAM, 1).is_none(), "TTL=0 must not be cached");

        cache.put("short.com", 1, 1, ANY_UPSTREAM, &response("short.com", 0, &[300], None));
        age(&cache, "short.com", ANY_UPSTREAM, 299);
        assert_eq!(first_ttl(&cache.get("short.com", 1, 1, ANY_UPSTREAM, 1).unwrap(), "short.com"), 1);

        expire(&cache, "short.com", ANY_UPSTREAM);
        assert!(cache.get("short.com", 1, 1, ANY_UPSTREAM, 1).is_none());
    }

    #[test]
    fn query_cacheability_rejects_non_standard_queries() {
        assert!(is_cacheable_query(&query(1, "example.com", 1)));

        let mut bare_opt = query(1, "example.com", 1);
        bare_opt[11] = 1;
        bare_opt.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
        assert!(is_cacheable_query(&bare_opt));

        let mut edns_ecs = query(1, "example.com", 1);
        edns_ecs[11] = 1;
        edns_ecs.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 4, 0, 8, 0, 0]);
        assert!(!is_cacheable_query(&edns_ecs));

        // Apple mDNSResponder sends EDNS0 EDE (15) + Padding (12) on every DoH/DoT query.
        let mut apple_padded = query(1, "example.com", 1);
        apple_padded[11] = 1;
        apple_padded.extend_from_slice(&[
            0, 0, 41, 0x02, 0x00, 0, 0, 0, 0, 0, 14, // OPT rdlen=14
            0, 15, 0, 2, 0, 0, // EDE (15), len 2
            0, 12, 0, 4, 0, 0, 0, 0, // Padding (12), len 4
        ]);
        assert!(is_cacheable_query(&apple_padded));

        // DNS Cookie (10) must still bypass shared cache.
        let mut edns_cookie = query(1, "example.com", 1);
        edns_cookie[11] = 1;
        edns_cookie.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 12, 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(!is_cacheable_query(&edns_cookie));

        let mut bad_opcode = query(1, "example.com", 1);
        bad_opcode[2] |= 0x20; // opcode 4 (NOTIFY)
        assert!(!is_cacheable_query(&bad_opcode));

        let with_answer = response("example.com", 0, &[60], None);
        assert!(!is_cacheable_query(&with_answer));
    }

    #[test]
    fn nxdomain_and_empty_answers_cap_at_sixty_seconds() {
        let cache = DnsCache::new(1600);
        cache.put("gone.com", 1, 1, ANY_UPSTREAM, &response("gone.com", 3, &[], Some(3600)));
        let hit = cache.get("gone.com", 1, 1, ANY_UPSTREAM, 5).unwrap();
        assert_eq!(hit[3] & 0x0f, 3);
        assert_eq!(first_ttl(&hit, "gone.com"), 60);

        cache.put("nodata.com", 1, 1, ANY_UPSTREAM, &response("nodata.com", 0, &[], Some(3600)));
        assert_eq!(first_ttl(&cache.get("nodata.com", 1, 1, ANY_UPSTREAM, 1).unwrap(), "nodata.com"), 60);
    }

    #[test]
    fn positive_answers_keep_their_minimum_ttl_within_bounds() {
        let cache = DnsCache::new(1600);
        cache.put("long.com", 1, 1, ANY_UPSTREAM, &response("long.com", 0, &[90_000, 500], None));
        assert_eq!(first_ttl(&cache.get("long.com", 1, 1, ANY_UPSTREAM, 1).unwrap(), "long.com"), 500);
        // The stored record is capped at the 3600s ceiling, so clients never outlive the entry.
        cache.put("huge.com", 1, 1, ANY_UPSTREAM, &response("huge.com", 0, &[90_000], None));
        assert_eq!(first_ttl(&cache.get("huge.com", 1, 1, ANY_UPSTREAM, 1).unwrap(), "huge.com"), 3600);
    }

    #[test]
    fn refuses_servfail_truncated_and_malformed_responses() {
        let cache = DnsCache::new(1600);
        cache.put("a.com", 1, 1, ANY_UPSTREAM, &response("a.com", 2, &[60], None));
        let mut truncated = response("a.com", 0, &[60], None);
        truncated[2] |= 0x02;
        cache.put("a.com", 1, 1, ANY_UPSTREAM, &truncated);
        cache.put("a.com", 1, 1, ANY_UPSTREAM, &[0u8; 11]);
        assert!(cache.get("a.com", 1, 1, ANY_UPSTREAM, 1).is_none());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn opt_record_is_left_alone() {
        let mut r = response("edns.com", 0, &[300], None);
        r[11] = 1;
        r.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
        let cache = DnsCache::new(1600);
        cache.put("edns.com", 1, 1, ANY_UPSTREAM, &r);
        age(&cache, "edns.com", ANY_UPSTREAM, 100);
        let hit = cache.get("edns.com", 1, 1, ANY_UPSTREAM, 1).unwrap();
        assert_eq!(first_ttl(&hit, "edns.com"), 200);
        let opt = hit.len() - 11;
        assert_eq!(&hit[opt + 5..opt + 9], &[0, 0, 0x80, 0], "OPT's flags must survive");
    }

    #[test]
    fn stays_within_max_entries_and_keeps_the_newest() {
        let cache = DnsCache::new(64);
        for i in 0..500 {
            let name = format!("host{i}.example");
            cache.put(&name, 1, 1, ANY_UPSTREAM, &response(&name, 0, &[300], None));
        }
        assert!(cache.len() <= 64, "len {}", cache.len());
        assert!(!cache.is_empty());
        assert!(cache.get("host499.example", 1, 1, ANY_UPSTREAM, 1).is_some());
    }

    #[test]
    fn expired_entries_are_reclaimed_before_live_ones() {
        let cache = DnsCache::new(64);
        cache.put("dead.example", 1, 1, ANY_UPSTREAM, &response("dead.example", 0, &[300], None));
        expire(&cache, "dead.example", ANY_UPSTREAM);
        for i in 0..128 {
            let name = format!("live{i}.example");
            cache.put(&name, 1, 1, ANY_UPSTREAM, &response(&name, 0, &[300], None));
        }
        assert!(cache.len() <= 64);
        assert!(cache.get("dead.example", 1, 1, ANY_UPSTREAM, 1).is_none());
    }

    #[test]
    fn separates_do_cd_flags_and_preserves_question_casing() {
        let cache = DnsCache::new(64);
        let k_plain = CacheKey::new("example.com", 1, 1, ANY_UPSTREAM, false, false);
        let k_do = CacheKey::new("example.com", 1, 1, ANY_UPSTREAM, true, false);
        cache.put_key(k_plain.clone(), &response("example.com", 0, &[300], None));
        assert!(cache.get_key(&k_do, 1, None).is_none(), "DO=1 must not get DO=0 answer");
        let q = query(9, "ExAmPlE.CoM", 1);
        let hit = cache.get_key(&k_plain, 9, Some(&q[12..])).unwrap();
        assert_eq!(&hit[12..q.len()], &q[12..], "0x20 question casing preserved");
    }
}
