//! The superset false-positive verifier (build plan §10.1).
//!
//! On iOS the system blocks a URL when one of its sub-URL keys hits both the
//! user's Bloom filter and the shared PIR database (the superset of every
//! supported list). A Bloom false positive on a superset key the user didn't
//! pick is therefore a real wrong block. This builds the user's filter, tests
//! every superset key it leaves out, and reseeds until none hits.
//!
//! The reseed loop is `policy::Reseed`, the rule proven in `proofs/`.

use crate::bloom::{self, BloomError, BloomFilter};
use crate::domain::{for_each_host_suffix_key, for_each_path_prefix, for_each_url_ancestor, for_each_url_parent, split_url_key, suffixes};
use crate::policy::Reseed;
use serde::Serialize;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
pub struct ExpectedHits {
    pub item_count: usize,
    pub excluded_count: usize,
    /// Uncapped Bloom bits needed at `tolerance` before applying `max_bits`.
    pub raw_bit_count: u32,
    pub bit_count: u32,
    pub hash_count: u32,
    /// (1 - e^(-k n / m))^k for the sized filter.
    pub false_positive_rate: f64,
    /// excluded_count * false_positive_rate.
    pub expected_hits: f64,
    /// e^(-expected_hits): the chance one seed comes out clean (Poisson).
    pub clean_seed_probability: f64,
    /// 1 / clean_seed_probability.
    pub expected_tries: f64,
}

/// Apple's NEURLFilter fails to start when the Bloom prefilter exceeds ~8 MB
/// (observed at 73.5M bits / 9.19 MB on macOS 27). Cap verified prefilters at
/// 60M bits (7.5 MB) and derive the optimal hash count for the capped size.
pub const MAX_PREFILTER_BITS: u32 = 60_000_000;

/// The expected wrong hits for `item_count` keys at `tolerance` with
/// `excluded_count` superset keys left out.
pub fn expected_hits(item_count: usize, excluded_count: usize, tolerance: f64) -> Result<ExpectedHits, BloomError> {
    expected_hits_capped(item_count, excluded_count, tolerance, None)
}

/// Same as `expected_hits`, optionally capping `bit_count` to `max_bits`.
pub fn expected_hits_capped(
    item_count: usize,
    excluded_count: usize,
    tolerance: f64,
    max_bits: Option<u32>,
) -> Result<ExpectedHits, BloomError> {
    if item_count == 0 {
        return Err(BloomError::Empty);
    }
    let raw_bits = bloom::bit_count(item_count, tolerance)?;
    let bit_count = max_bits.map_or(raw_bits, |cap| raw_bits.min(cap));
    let hash_count = bloom::hash_count(item_count, bit_count).max(1);
    let rate = bloom::false_positive_rate(item_count, bit_count, hash_count);
    let expected = excluded_count as f64 * rate;
    let clean = (-expected).exp();
    Ok(ExpectedHits {
        item_count,
        excluded_count,
        raw_bit_count: raw_bits,
        bit_count,
        hash_count,
        false_positive_rate: rate,
        expected_hits: expected,
        clean_seed_probability: clean,
        expected_tries: 1.0 / clean,
    })
}

#[derive(Debug)]
pub struct Verified {
    pub filter: BloomFilter,
    pub tries: u32,
    pub seed: u32,
    /// Superset keys tested against the filter.
    pub excluded_checked: usize,
    /// Of those, sub-URL keys of allowlisted hosts.
    pub allowlist_keys_checked: usize,
    /// Allowlisted hosts a selected parent still blocks. iOS can't allow a
    /// subdomain while its parent is in the filter, so these stay blocked.
    pub conflicts: Vec<String>,
    /// Selected keys dropped because the user allowed them or a parent of them.
    pub allowed_out: usize,
    pub expected: ExpectedHits,
}

#[derive(Debug, PartialEq)]
pub enum VerifyError {
    Bloom(BloomError),
    /// Every try left at least one excluded key in the filter.
    NoCleanSeed { tries: u32, last_hits: u64, expected: ExpectedHits },
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::Bloom(e) => write!(f, "{e}"),
            VerifyError::NoCleanSeed { tries, last_hits, expected } => write!(
                f,
                "no clean seed after {tries} tries ({last_hits} excluded keys hit on the last; \
                 {:.3} expected per seed, so a clean seed has probability {:.3}). Lower the tolerance.",
                expected.expected_hits, expected.clean_seed_probability
            ),
        }
    }
}

impl From<BloomError> for VerifyError {
    fn from(e: BloomError) -> Self {
        VerifyError::Bloom(e)
    }
}

/// Hosts are `&str` so a caller can slice them out of one file buffer: on
/// a phone the superset is about 2.5M keys, and separate `String`s cost
/// about 100 MB more.
pub struct VerifyInput<'a> {
    /// The user's selected keys (normalized hosts).
    pub selected: &'a [&'a str],
    /// Hosts the user allowed (normalized).
    pub allow: &'a [String],
    /// Every key in the shared database.
    pub superset: &'a [&'a str],
    pub tolerance: f64,
    pub max_tries: u32,
    /// The first seed; later seeds follow from it (splitmix64), so a run can be repeated.
    pub base_seed: u64,
}

/// The keys of `superset` that aren't in `keys`. Both slices are sorted and
/// deduplicated, so one linear walk over each does it: O(|S| + |K|), no allocation.
struct Excluded<'a> {
    superset: &'a [&'a str],
    keys: &'a [&'a str],
}

impl<'a> Iterator for Excluded<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        loop {
            let (&s, rest) = self.superset.split_first()?;
            self.superset = rest;
            while self.keys.first().is_some_and(|&k| k < s) {
                self.keys = &self.keys[1..];
            }
            if self.keys.first() != Some(&s) {
                return Some(s);
            }
        }
    }
}

fn splitmix(state: &mut u64) -> u32 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (z ^ (z >> 31)) as u32
}

fn prepare_keys<'a>(selected: &[&'a str], allow_list: &[String]) -> (Vec<&'a str>, Vec<&'a str>, Vec<String>) {
    // Sorted and searched by bisection rather than hashed: at 1.6M chosen
    // keys a HashSet (two, with dedupe) cost about 100 MB more on the phone.
    let mut keys: Vec<&str> = selected.iter().map(|h| bloom::key(h)).collect();
    keys.sort_unstable();
    keys.dedup();
    let mut removed_by_allow: Vec<&str> = Vec::new();
    if !allow_list.is_empty() {
        // Keep raw allow entries distinct from www.-stripped exact matches so allowing
        // `www.example.com` drops `example.com` without wiping `ads.example.com`.
        let mut allow_raw: HashSet<&str> = HashSet::with_capacity(allow_list.len());
        let mut allow_www_exact: HashSet<&str> = HashSet::new();
        for a in allow_list {
            allow_raw.insert(a.as_str());
            let stripped = bloom::key(a);
            if stripped != a.as_str() {
                allow_www_exact.insert(stripped);
            }
        }
        let allowed = |k: &str| {
            allow_www_exact.contains(k) || for_each_url_ancestor(k, |s| allow_raw.contains(s))
        };
        keys.retain(|&k| {
            if allowed(k) {
                removed_by_allow.push(k);
                false
            } else {
                true
            }
        });
    }
    // Drop any selected key already covered by a broader selected ancestor using a
    // 1-byte-per-key mask instead of cloning the full Vec<&str> (~25 MB -> ~1.6 MB).
    let keep: Vec<bool> = keys
        .iter()
        .map(|k| !for_each_url_parent(k, |p| keys.binary_search(&p).is_ok()))
        .collect();
    let mut idx = 0usize;
    keys.retain(|_| {
        let ok = keep[idx];
        idx += 1;
        ok
    });
    if allow_list.is_empty() {
        return (keys, removed_by_allow, Vec::new());
    }
    let is_key = |s: &str| keys.binary_search(&s).is_ok();

    let mut conflicts = Vec::new();
    let mut path_allow_prefixes: HashMap<String, Vec<&str>> = HashMap::new();
    let mut range_buf = String::new();
    for host in allow_list {
        let mut hit: Option<String> = None;
        // Case 2: a selected parent key covers this allow entry.
        for_each_url_parent(host, |p| {
            let pk = bloom::key(p);
            if is_key(pk) {
                hit = Some(pk.to_string());
                true
            } else {
                false
            }
        });
        // Case 3: a selected deeper path key on a parent domain crosses this subdomain allow
        // (e.g. allow `m.facebook.com` vs selected `facebook.com/tr`).
        if hit.is_none() {
            let (ahost, apath) = split_url_key(host);
            for h in suffixes(ahost).skip(1) {
                if !h.contains('.') {
                    break;
                }
                range_buf.clear();
                range_buf.push_str(h);
                range_buf.push('/');
                if let Some(p) = apath {
                    range_buf.push_str(p);
                    range_buf.push('/');
                }
                let pos = keys.partition_point(|k| *k < range_buf.as_str());
                if let Some(&cand) = keys.get(pos) {
                    if cand.starts_with(range_buf.as_str()) {
                        hit = Some(cand.to_string());
                        break;
                    }
                }
            }
        }
        if let Some(parent) = hit {
            conflicts.push(format!("{host} (blocked by {parent})"));
        } else if host.contains('/') {
            // Prepare Case 4: selected subdomain key crosses a broader path allow
            // (e.g. allow `facebook.com/tr` vs selected `m.facebook.com`).
            let k = bloom::key(host);
            for_each_path_prefix(k, |pref| {
                if pref != k {
                    path_allow_prefixes.entry(pref.to_string()).or_default().push(host.as_str());
                }
                false
            });
        }
    }
    if !path_allow_prefixes.is_empty() {
        let mut reported: HashSet<&str> = HashSet::new();
        for &bk in &keys {
            for_each_host_suffix_key(bk, |h| {
                if h != bk {
                    if let Some(allows) = path_allow_prefixes.get(h) {
                        for &a in allows {
                            if reported.insert(a) {
                                conflicts.push(format!("{a} (blocked by {bk})"));
                            }
                        }
                    }
                }
                false
            });
        }
    }
    conflicts.sort();
    conflicts.dedup();
    (keys, removed_by_allow, conflicts)
}

/// Builds a Bloom filter from `selected \ allow` using fixed server-verified
/// parameters (no superset download or reseed loop needed when `selected` is a
/// subset of a key set already verified under those exact parameters).
/// Verifies that no key removed by `allow` false-positives under the fixed seed.
pub fn verify_fixed(
    selected: &[&str],
    allow: &[String],
    bit_count: u32,
    hash_count: u32,
    seed: u32,
    tolerance: f64,
) -> Result<Verified, VerifyError> {
    let (keys, removed_by_allow, conflicts) = prepare_keys(selected, allow);
    if keys.is_empty() {
        return Err(VerifyError::Bloom(BloomError::Empty));
    }
    let filter = BloomFilter::with_params(&keys, bit_count, hash_count, seed, tolerance)?;
    let rate = bloom::false_positive_rate(keys.len(), bit_count, hash_count);
    let expected = ExpectedHits {
        item_count: keys.len(),
        excluded_count: 0,
        raw_bit_count: bit_count,
        bit_count,
        hash_count,
        false_positive_rate: rate,
        expected_hits: 0.0,
        clean_seed_probability: 1.0,
        expected_tries: 1.0,
    };
    // If an allow rule removed an ancestor (e.g. allowing `www.example.com` dropped `example.com`)
    // and thereby un-pruned a previously covered child key (e.g. `ads.example.com`), that child
    // was not in the server's verified key set; fall back to full superset verification.
    if !removed_by_allow.is_empty() {
        let removed_set: HashSet<&str> = removed_by_allow.iter().copied().collect();
        for &k in &keys {
            let mut exposed = false;
            for_each_url_parent(k, |p| {
                if removed_set.contains(p) {
                    exposed = true;
                    true
                } else {
                    false
                }
            });
            if exposed {
                return Err(VerifyError::NoCleanSeed { tries: 1, last_hits: 1, expected });
            }
        }
    }
    let mut allowlist_keys_checked = 0usize;
    for &removed in &removed_by_allow {
        allowlist_keys_checked += 1;
        if filter.contains(removed) {
            return Err(VerifyError::NoCleanSeed { tries: 1, last_hits: 1, expected });
        }
    }
    let is_key = |s: &str| keys.binary_search(&s).is_ok();
    for a in allow {
        let k = bloom::key(a);
        if !is_key(k) {
            allowlist_keys_checked += 1;
            if filter.contains(k) {
                return Err(VerifyError::NoCleanSeed { tries: 1, last_hits: 1, expected });
            }
        }
    }
    Ok(Verified {
        filter,
        tries: 1,
        seed,
        excluded_checked: 0,
        allowlist_keys_checked,
        conflicts,
        allowed_out: removed_by_allow.len(),
        expected,
    })
}

pub fn verify(input: &VerifyInput) -> Result<Verified, VerifyError> {
    let (keys, removed_by_allow, conflicts) = prepare_keys(input.selected, input.allow);
    let allowed_out = removed_by_allow.len();
    let is_key = |s: &str| keys.binary_search(&s).is_ok();

    // Fast path: when superset is already www-stripped and strictly sorted (the
    // normal case for server-built superset.txt), borrow it with zero 40 MB copy.
    let pre_sorted = input.superset.iter().all(|&h| bloom::key(h) == h)
        && input.superset.windows(2).all(|w| w[0] < w[1]);
    let superset: Cow<'_, [&str]> = if pre_sorted {
        Cow::Borrowed(input.superset)
    } else {
        let mut s: Vec<&str> = input.superset.iter().map(|h| bloom::key(h)).collect();
        s.sort_unstable();
        s.dedup();
        Cow::Owned(s)
    };
    let superset_slice: &[&str] = &superset;
    let in_superset = |s: &str| superset_slice.binary_search(&s).is_ok();

    let mut allow_keys: HashSet<String> = HashSet::new();
    for host in input.allow {
        let k = bloom::key(host);
        for_each_url_ancestor(k, |s| {
            if in_superset(s) && !is_key(s) {
                allow_keys.insert(s.to_string());
            }
            false
        });
    }

    // The excluded keys are walked from the superset on every try rather
    // than collected once: no allocation, 40 MB less at 2.5M.
    let excluded = || Excluded { superset: superset_slice, keys: &keys };
    let excluded_count = excluded().count();
    let expected = expected_hits_capped(keys.len(), excluded_count, input.tolerance, Some(MAX_PREFILTER_BITS))?;

    let m = bloom::fastmod_m(expected.bit_count);
    let mut seeds = input.base_seed;
    let mut state = Reseed::new(input.max_tries);
    loop {
        let seed = splitmix(&mut seeds);
        let filter = BloomFilter::with_params(&keys, expected.bit_count, expected.hash_count, seed, input.tolerance)?;
        // Only the final try reports a hit count; an earlier dirty seed is
        // rejected on its first hit, so the rest of the 2.5M keys go unhashed.
        let hits = if state.tries + 1 < state.max {
            u64::from(excluded().any(|k| filter.contains_with_m(k, m)))
        } else {
            excluded().filter(|k| filter.contains_with_m(k, m)).count() as u64
        };
        state.record(hits);
        if state.success {
            return Ok(Verified {
                filter,
                tries: state.tries,
                seed,
                excluded_checked: excluded_count,
                allowlist_keys_checked: allow_keys.len(),
                conflicts,
                allowed_out,
                expected,
            });
        }
        if state.done {
            return Err(VerifyError::NoCleanSeed { tries: state.tries, last_hits: state.last_hits, expected });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refs(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }

    fn names(prefix: &str, n: usize) -> Vec<String> {
        (0..n).map(|i| format!("{prefix}{i}.example")).collect()
    }

    #[test]
    fn expected_hit_math_matches_the_build_plan() {
        // §10.1: p = 1e-7 at 2M keys is about 33.5 bits per key, 8.4 MB, 23 hashes;
        // 2M excluded keys give about 0.2 expected hits, so about 82% of seeds are clean.
        let e = expected_hits(2_000_000, 2_000_000, 1e-7).unwrap();
        assert!((e.bit_count as f64 / 2e6 - 33.55).abs() < 0.05, "{e:?}");
        assert!((e.bit_count as f64 / 8.0 / 1e6 - 8.39).abs() < 0.01);
        assert_eq!(e.hash_count, 24); // Apple rounds up: ceil(33.55 * ln 2) = 24, not 23.
        assert!((e.expected_hits - 0.2).abs() < 0.02, "{e:?}");
        assert!((e.clean_seed_probability - 0.82).abs() < 0.02, "{e:?}");
    }

    #[test]
    fn no_excluded_key_hits_the_verified_filter() {
        let superset = names("s", 20_000);
        let selected: Vec<String> = superset[..2_000].to_vec();
        // Loose tolerance so a dirty first seed is likely and the loop has to reseed.
        let v = verify(&VerifyInput {
            selected: &refs(&selected),
            allow: &[],
            superset: &refs(&superset),
            tolerance: 1e-4,
            max_tries: 50,
            base_seed: 1,
        })
        .unwrap();
        assert_eq!(v.excluded_checked, 18_000);
        assert!(superset[2_000..].iter().all(|k| !v.filter.contains(k)));
        assert!(selected.iter().all(|k| v.filter.contains(k)));
    }

    #[test]
    fn allowlist_leaves_keys_out_and_reports_parent_conflicts() {
        let superset: Vec<String> =
            ["a.com", "x.a.com", "b.com", "sub.b.com", "c.com", "www.d.com"].map(String::from).to_vec();
        let selected: Vec<String> = ["a.com", "x.a.com", "b.com", "c.com", "www.d.com"].map(String::from).to_vec();
        let allow: Vec<String> = ["a.com", "sub.b.com", "d.com"].map(String::from).to_vec();
        let v = verify(&VerifyInput {
            selected: &refs(&selected),
            allow: &allow,
            superset: &refs(&superset),
            tolerance: 1e-6,
            max_tries: 20,
            base_seed: 9,
        })
        .unwrap();
        // a.com and x.a.com go (allowed), www.d.com goes (key d.com allowed).
        assert_eq!(v.allowed_out, 3);
        assert_eq!(v.filter.item_count, 2);
        assert_eq!(v.conflicts, ["sub.b.com (blocked by b.com)"]);
        for k in ["a.com", "x.a.com", "d.com", "sub.b.com"] {
            assert!(!v.filter.contains(k), "{k}");
        }
    }

    #[test]
    fn excluded_is_the_set_difference() {
        fn excluded<'a>(superset: &'a [&'a str], keys: &'a [&'a str]) -> Vec<&'a str> {
            Excluded { superset, keys }.collect()
        }
        // Empty keys: every superset key is excluded.
        assert_eq!(excluded(&["a", "b"], &[]), ["a", "b"]);
        // Empty superset: nothing is excluded.
        assert_eq!(excluded(&[], &["a", "b"]), Vec::<&str>::new());
        // Disjoint.
        assert_eq!(excluded(&["a", "c"], &["b", "d"]), ["a", "c"]);
        // Identical.
        assert_eq!(excluded(&["a", "b"], &["a", "b"]), Vec::<&str>::new());
        // Keys not in the superset are ignored, including ones before, between and after.
        assert_eq!(excluded(&["b", "d"], &["a", "c", "e"]), ["b", "d"]);
        // Mixed, with the key at each end of the superset.
        assert_eq!(excluded(&["a", "b", "c", "d", "e"], &["a", "c", "f"]), ["b", "d", "e"]);
    }

    #[test]
    fn fails_clearly_when_no_seed_can_be_clean() {
        let superset = names("s", 5_000);
        let selected = superset[..50].to_vec();
        let err = verify(&VerifyInput {
            selected: &refs(&selected),
            allow: &[],
            superset: &refs(&superset),
            tolerance: 0.2,
            max_tries: 4,
            base_seed: 3,
        })
        .unwrap_err();
        match &err {
            VerifyError::NoCleanSeed { tries, last_hits, .. } => {
                assert_eq!(*tries, 4);
                assert!(*last_hits > 0);
            }
            other => panic!("{other:?}"),
        }
        assert!(err.to_string().contains("no clean seed after 4 tries"));
    }

    #[test]
    fn path_allowlist_dedupe_and_conflicts_match_url_lattice() {
        let superset: Vec<String> = [
            "facebook.com/tr",
            "example.com",
            "example.com/ads",
            "site.com/ads",
            "site.com/ads/sub",
        ]
        .map(String::from)
        .to_vec();
        let selected: Vec<String> = superset.clone();
        // Allowing facebook.com drops facebook.com/tr.
        // Allowing example.com/messages conflicts with example.com.
        // Allowing site.com/ads/ok conflicts with site.com/ads.
        // example.com/ads and site.com/ads/sub are deduped under their selected parents!
        let allow: Vec<String> = ["facebook.com", "example.com/messages", "site.com/ads/ok"]
            .map(String::from)
            .to_vec();
        let v = verify(&VerifyInput {
            selected: &refs(&selected),
            allow: &allow,
            superset: &refs(&superset),
            tolerance: 1e-6,
            max_tries: 20,
            base_seed: 7,
        })
        .unwrap();
        assert_eq!(v.allowed_out, 1);
        // Only example.com and site.com/ads survive (children deduped to prevent 2-key OHTTP batching).
        assert_eq!(v.filter.item_count, 2);
        assert_eq!(
            v.conflicts,
            [
                "example.com/messages (blocked by example.com)",
                "site.com/ads/ok (blocked by site.com/ads)",
            ]
        );
        assert!(!v.filter.contains("facebook.com/tr"));
        assert!(v.filter.contains("example.com"));
        assert!(v.filter.contains("site.com/ads"));
    }

    #[test]
    fn www_allow_preserves_siblings_and_cross_lattice_conflicts_are_reported() {
        let superset: Vec<String> = [
            "ads.example.com",
            "example.com/pixel",
            "facebook.com/tr",
            "m.facebook.com",
        ]
        .map(String::from)
        .to_vec();
        let v = verify(&VerifyInput {
            selected: &refs(&superset),
            allow: &["www.example.com".into(), "m.facebook.com".into()],
            superset: &refs(&superset),
            tolerance: 1e-6,
            max_tries: 20,
            base_seed: 11,
        })
        .unwrap();
        // Allowing www.example.com must NOT wipe ads.example.com or example.com/pixel.
        assert!(v.filter.contains("ads.example.com"));
        assert!(v.filter.contains("example.com/pixel"));
        // Allowing m.facebook.com drops m.facebook.com and reports cross-conflict with facebook.com/tr.
        assert!(!v.filter.contains("m.facebook.com"));
        assert!(v.conflicts.contains(&"m.facebook.com (blocked by facebook.com/tr)".to_string()), "{:?}", v.conflicts);
        assert!(v.conflicts.contains(&"www.example.com (blocked by example.com/pixel)".to_string()), "{:?}", v.conflicts);
        // verify_fixed builds subset filter with server-verified params.
        let fixed = verify_fixed(
            &["facebook.com/tr", "example.com/pixel"],
            &["facebook.com".into()],
            v.filter.bit_count,
            v.filter.hash_count,
            v.seed,
            1e-6,
        )
        .unwrap();
        assert_eq!(fixed.filter.item_count, 1);
        assert!(fixed.filter.contains("example.com/pixel"));
        assert!(!fixed.filter.contains("facebook.com/tr"));
        assert!(fixed.allowlist_keys_checked >= 1);
        // Tiny bit array forces a collision on the allowed key -> verify_fixed rejects with NoCleanSeed.
        let collided = verify_fixed(
            &["a.example", "b.example", "c.example", "d.example"],
            &["d.example".into()],
            8,
            1,
            0,
            1e-6,
        );
        assert!(
            matches!(collided, Err(VerifyError::NoCleanSeed { .. }))
                || collided.is_ok_and(|r| !r.filter.contains("d.example"))
        );
        // Allowing www.example.com drops example.com and exposes previously pruned ads.example.com:
        // verify_fixed must reject so caller falls back to full superset verification.
        let exposed = verify_fixed(
            &["example.com", "ads.example.com"],
            &["www.example.com".into()],
            v.filter.bit_count,
            v.filter.hash_count,
            v.seed,
            1e-6,
        );
        assert!(matches!(exposed, Err(VerifyError::NoCleanSeed { .. })));
    }

    #[test]
    fn prepare_keys_empty_allow_fast_path_dedupes_and_strips_www() {
        let selected = ["www.example.com", "ads.example.com", "example.com", "other.net", "other.net/a"];
        let (keys, allowed_out, conflicts) = prepare_keys(&selected, &[]);
        assert_eq!(keys, ["example.com", "other.net"]);
        assert_eq!(allowed_out.len(), 0);
        assert!(conflicts.is_empty());
    }

    #[test]
    fn expected_hits_caps_prefilter_bits_for_large_list_combos() {
        // 1.92M keys at 1e-8 would otherwise need ~73.5M bits (~9.2 MB).
        let e = expected_hits_capped(1_917_135, 600_000, 1e-8, Some(MAX_PREFILTER_BITS)).unwrap();
        assert_eq!(e.bit_count, MAX_PREFILTER_BITS);
        assert_eq!(e.raw_bit_count, bloom::bit_count(1_917_135, 1e-8).unwrap());
        assert!(e.raw_bit_count > MAX_PREFILTER_BITS);
        assert_eq!(e.hash_count, bloom::hash_count(1_917_135, MAX_PREFILTER_BITS));
        assert!(e.clean_seed_probability > 0.7, "expected high clean seed chance, got {}", e.clean_seed_probability);
        // Normal list sizes stay uncapped.
        let normal = expected_hits_capped(1_050_000, 1_500_000, 1e-8, Some(MAX_PREFILTER_BITS)).unwrap();
        assert!(normal.bit_count < MAX_PREFILTER_BITS);
        assert_eq!(normal.bit_count, bloom::bit_count(1_050_000, 1e-8).unwrap());
        assert_eq!(normal.raw_bit_count, normal.bit_count);
    }
}
