//! The Bloom filter format of Apple's URL filter (`NEURLFilterManager`),
//! ported from the SwiftBloomFilter framework in Apple's "Filtering traffic
//! by URL" sample, which BloomFilterTool uses:
//!
//! - bitCount  = UInt32(ceil(-(n * ln p) / ln(2)^2))
//! - hashCount = UInt32(ceil(bitCount / n * ln 2))     (ceil, not round)
//! - byteCount = (bitCount + 7) / 8
//! - for i in 0..<hashCount: index = (fnv1a32 &+ i &* murmur3_32(seed)) % bitCount,
//!   all in wrapping UInt32 arithmetic over the key's UTF-8 bytes
//! - bit `index` is bit `index % 8` (least significant first) of byte `index / 8`
//!
//! Keys are Punycoded hosts with no leading `www.` (`key`).

use base64::Engine;
use std::fmt::Write;

pub fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in data {
        hash = 0x0100_0193u32.wrapping_mul(hash ^ byte as u32);
    }
    hash
}

pub fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let blocks = data.len() / 4;
    for i in 0..blocks {
        let mut k = u32::from_le_bytes(data[i * 4..i * 4 + 4].try_into().unwrap());
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = &data[blocks * 4..];
    let mut k: u32 = 0;
    if tail.len() == 3 {
        k ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k ^= (tail[1] as u32) << 8;
    }
    if !tail.is_empty() {
        k ^= tail[0] as u32;
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

#[derive(Debug, PartialEq)]
pub enum BloomError {
    Empty,
    Tolerance,
    /// The filter would need more than 2^32 - 1 bits.
    TooLarge,
}

impl std::fmt::Display for BloomError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            BloomError::Empty => "items must not be empty",
            BloomError::Tolerance => "falsePositiveTolerance must be greater than zero and less than one",
            BloomError::TooLarge => "the filter needs more than 2^32 - 1 bits",
        })
    }
}

/// Daniel Lemire's exact `fastmod` u32 reciprocal (`ceil(2^64 / d)` for `d >= 2`,
/// `0` for `d <= 1` so `fastmod` returns `0` without a branch in the inner loop).
#[inline(always)]
pub(crate) fn fastmod_m(d: u32) -> u64 {
    if d <= 1 { 0 } else { u64::MAX / (d as u64) + 1 }
}

/// Exact remainder `x % d` for all `x: u32` and `d >= 1` using `m = fastmod_m(d)`.
#[inline(always)]
fn fastmod(x: u32, m: u64, d: u32) -> u32 {
    let lowbits = m.wrapping_mul(x as u64);
    (((lowbits as u128) * (d as u128)) >> 64) as u32
}

/// Apple's `calculateBitCount`.
pub fn bit_count(item_count: usize, tolerance: f64) -> Result<u32, BloomError> {
    let bits = (-(item_count as f64 * tolerance.ln() / std::f64::consts::LN_2.powi(2))).ceil();
    if bits > u32::MAX as f64 {
        return Err(BloomError::TooLarge);
    }
    Ok(bits as u32)
}

/// Apple's `calculateHashCount`.
pub fn hash_count(item_count: usize, bit_count: u32) -> u32 {
    ((bit_count as f64 / item_count as f64) * std::f64::consts::LN_2).ceil() as u32
}

#[derive(Clone, Debug, PartialEq)]
pub struct BloomFilter {
    pub item_count: usize,
    pub false_positive_tolerance: f64,
    pub murmur_seed: u32,
    pub bit_count: u32,
    pub hash_count: u32,
    pub bits: Vec<u8>,
}

impl BloomFilter {
    pub fn new<S: AsRef<str>>(items: &[S], tolerance: f64, murmur_seed: u32) -> Result<BloomFilter, BloomError> {
        if items.is_empty() {
            return Err(BloomError::Empty);
        }
        if !(tolerance > 0.0 && tolerance < 1.0) {
            return Err(BloomError::Tolerance);
        }
        let bit_count = bit_count(items.len(), tolerance)?;
        let hash_count = hash_count(items.len(), bit_count);
        Self::with_params(items, bit_count, hash_count, murmur_seed, tolerance)
    }

    /// Builds a filter using explicit pre-verified parameters (used when a
    /// client builds a subset of a server-verified key set without re-verifying).
    pub fn with_params<S: AsRef<str>>(
        items: &[S],
        bit_count: u32,
        hash_count: u32,
        murmur_seed: u32,
        tolerance: f64,
    ) -> Result<BloomFilter, BloomError> {
        if bit_count == 0 || hash_count == 0 {
            return Err(BloomError::Empty);
        }
        if !(tolerance > 0.0 && tolerance < 1.0) {
            return Err(BloomError::Tolerance);
        }
        let mut filter = BloomFilter {
            item_count: items.len(),
            false_positive_tolerance: tolerance,
            murmur_seed,
            bit_count,
            hash_count,
            bits: vec![0; bit_count.div_ceil(8) as usize],
        };
        let m = fastmod_m(bit_count);
        for item in items {
            filter.insert_with_m(item.as_ref(), m);
        }
        Ok(filter)
    }

    pub fn byte_count(&self) -> usize {
        self.bits.len()
    }

    #[cfg(test)]
    fn indices(&self, key: &str) -> Vec<u32> {
        let m = fastmod_m(self.bit_count);
        let data = key.as_bytes();
        let mut acc = fnv1a32(data);
        let murmur = murmur3_32(data, self.murmur_seed);
        (0..self.hash_count)
            .map(|_| {
                let idx = fastmod(acc, m, self.bit_count);
                acc = acc.wrapping_add(murmur);
                idx
            })
            .collect()
    }

    #[cfg(test)]
    fn insert(&mut self, key: &str) {
        self.insert_with_m(key, fastmod_m(self.bit_count));
    }

    fn insert_with_m(&mut self, key: &str, m: u64) {
        let data = key.as_bytes();
        let mut acc = fnv1a32(data);
        let murmur = murmur3_32(data, self.murmur_seed);
        for _ in 0..self.hash_count {
            let index = fastmod(acc, m, self.bit_count);
            self.bits[(index / 8) as usize] |= 1 << (index % 8);
            acc = acc.wrapping_add(murmur);
        }
    }

    pub fn contains(&self, key: &str) -> bool {
        self.contains_with_m(key, fastmod_m(self.bit_count))
    }

    /// Checks membership using a precomputed `fastmod_m(self.bit_count)`.
    /// Probes 4 indices at a time without branching between them so the CPU
    /// overlaps random bit loads and rejects ~94% of misses on one branch.
    pub(crate) fn contains_with_m(&self, key: &str, m: u64) -> bool {
        let data = key.as_bytes();
        let mut acc = fnv1a32(data);
        let murmur = murmur3_32(data, self.murmur_seed);
        let mut i = 0u32;
        while self.hash_count - i >= 4 {
            let i0 = fastmod(acc, m, self.bit_count);
            acc = acc.wrapping_add(murmur);
            let i1 = fastmod(acc, m, self.bit_count);
            acc = acc.wrapping_add(murmur);
            let i2 = fastmod(acc, m, self.bit_count);
            acc = acc.wrapping_add(murmur);
            let i3 = fastmod(acc, m, self.bit_count);
            acc = acc.wrapping_add(murmur);
            let ok = ((self.bits[(i0 / 8) as usize] >> (i0 % 8))
                & (self.bits[(i1 / 8) as usize] >> (i1 % 8))
                & (self.bits[(i2 / 8) as usize] >> (i2 % 8))
                & (self.bits[(i3 / 8) as usize] >> (i3 % 8)))
                & 1;
            if ok == 0 {
                return false;
            }
            i += 4;
        }
        for _ in i..self.hash_count {
            let idx = fastmod(acc, m, self.bit_count);
            if self.bits[(idx / 8) as usize] & (1 << (idx % 8)) == 0 {
                return false;
            }
            acc = acc.wrapping_add(murmur);
        }
        true
    }

    /// The false-positive rate of this filter with its items in it:
    /// (1 - e^(-k n / m))^k.
    pub fn expected_false_positive_rate(&self) -> f64 {
        false_positive_rate(self.item_count, self.bit_count, self.hash_count)
    }

    /// The property list `PropertyListEncoder` (XML) writes for Apple's
    /// `BloomFilter`, which is what BloomFilterTool saves and SimpleURLFilter reads.
    pub fn to_plist(&self) -> String {
        let mut out = String::with_capacity(self.bits.len() * 4 / 3 + 512);
        out.push_str(concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n<dict>\n"
        ));
        let _ = write!(out, "\t<key>bitCount</key>\n\t<integer>{}</integer>\n", self.bit_count);
        let _ = write!(out, "\t<key>byteCount</key>\n\t<integer>{}</integer>\n", self.bits.len());
        out.push_str("\t<key>data</key>\n\t<data>\n");
        let encoded = base64::engine::general_purpose::STANDARD.encode(&self.bits);
        // Foundation writes base64 in lines of 68 characters at the value's indent.
        for line in encoded.as_bytes().chunks(68) {
            out.push('\t');
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str("\t</data>\n");
        let _ = write!(
            out,
            "\t<key>falsePositiveTolerance</key>\n\t<real>{}</real>\n",
            format_real(self.false_positive_tolerance)
        );
        let _ = write!(out, "\t<key>hashCount</key>\n\t<integer>{}</integer>\n", self.hash_count);
        let _ = write!(out, "\t<key>itemCount</key>\n\t<integer>{}</integer>\n", self.item_count);
        let _ = write!(out, "\t<key>murmurSeed</key>\n\t<integer>{}</integer>\n", self.murmur_seed);
        out.push_str("</dict>\n</plist>\n");
        out
    }
}

/// Foundation prints a `<real>` with the shortest form that round-trips
/// (`0.001`, `1e-05`).
fn format_real(value: f64) -> String {
    let plain = format!("{value}");
    let exp = format!("{value:e}");
    // Rust writes 1e-5; Foundation (printf %.17g, shortened) writes 1e-05.
    if plain.len() <= exp.len() + 1 {
        return plain;
    }
    let (mantissa, power) = exp.split_once('e').unwrap();
    let (sign, digits) = power.strip_prefix('-').map_or(("+", power), |d| ("-", d));
    format!("{mantissa}e{sign}{digits:0>2}")
}

pub fn false_positive_rate(item_count: usize, bit_count: u32, hash_count: u32) -> f64 {
    let k = hash_count as f64;
    (1.0 - (-k * item_count as f64 / bit_count as f64).exp()).powf(k)
}

/// The key a host or `host/path` becomes in the filter: no leading `www.`
/// unless stripping it leaves a single label (`www.com` and `www.com/a.js`
/// keep `www.`). The URL filter tries hosts with and without `www.` itself,
/// so dropping it widens nothing.
pub fn key(host: &str) -> &str {
    let host_part = host.split('/').next().unwrap_or(host);
    match host_part.strip_prefix("www.") {
        Some(rest) if rest.contains('.') => &host[4..],
        _ => host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Apple's FNVHashTests.
    #[test]
    fn fnv_matches_apple_vectors() {
        for (input, expected) in [
            ("", 0x811c9dc5u32),
            ("a", 0xe40c292c),
            ("test", 0xafd071e5),
            ("foobar", 0xbf9cf968),
            ("Hello, world!", 0xed90f094),
            ("The quick brown fox jumps over the lazy dog", 0x048fff90),
        ] {
            assert_eq!(fnv1a32(input.as_bytes()), expected, "{input:?}");
        }
        assert_eq!(fnv1a32(b"Hello!\x01\xFF\xED"), 0xfd9d3881);
    }

    /// Apple's MurmurHashTests.
    #[test]
    fn murmur_matches_apple_vectors() {
        for (input, seed, expected) in [
            ("", 0x00000000u32, 0x00000000u32),
            ("", 0x00000001, 0x514E28B7),
            ("", 0xffffffff, 0x81F16F39),
            ("test", 0x00000000, 0xba6bd213),
            ("test", 0x9747b28c, 0x704b81dc),
            ("foobar", 0x00000000, 0xa4c4d4bd),
            ("Hello, world!", 0x00000000, 0xc0363e43),
            ("Hello, world!", 0x9747b28c, 0x24884CBA),
            ("The quick brown fox jumps over the lazy dog", 0x00000000, 0x2e4ff723),
            ("The quick brown fox jumps over the lazy dog", 0x9747b28c, 0x2FA826CD),
        ] {
            assert_eq!(murmur3_32(input.as_bytes(), seed), expected, "{input:?} {seed:#x}");
        }
    }

    /// Apple's bitCount100, hashCount100, byteCount100 and filter100.
    #[test]
    fn filter_matches_apple_filter100() {
        assert_eq!(bit_count(10, 0.001).unwrap(), 144);
        assert_eq!(hash_count(10, 144), 10);
        let items = [
            "example.com",
            "example2.com",
            "example3.com",
            "example4.com",
            "example5.com",
            "example6.com",
            "example7.com",
            "example8.com",
            "example9.com",
            "example10.com/resource?query=bugs",
        ];
        let filter = BloomFilter::new(&items, 0.001, 1_267_652_889).unwrap();
        assert_eq!((filter.bit_count, filter.byte_count(), filter.hash_count), (144, 18, 10));
        assert_eq!(base64::engine::general_purpose::STANDARD.encode(&filter.bits), "JGguOvZzlBEHYkUWJC5vw/eH");
        assert!(items.iter().all(|i| filter.contains(i)));
    }

    #[test]
    fn bit_order_is_least_significant_first() {
        // One key, one hash, 16 bits: the index lands in the byte and bit Apple's setBit picks.
        let key = "a";
        let mut filter = BloomFilter::new(&[key], 0.5, 7).unwrap();
        filter.hash_count = 1;
        filter.bits.iter_mut().for_each(|b| *b = 0);
        filter.insert(key);
        let index = fnv1a32(b"a") % filter.bit_count;
        let set: Vec<(usize, u8)> =
            filter.bits.iter().enumerate().filter(|(_, b)| **b != 0).map(|(i, b)| (i, *b)).collect();
        assert_eq!(set, [((index / 8) as usize, 1u8 << (index % 8))]);
    }

    #[test]
    fn index_arithmetic_wraps_in_u32() {
        // i * murmur and fnv + i * murmur overflow u32 and must wrap, not widen.
        let filter = BloomFilter::new(&["example.com"], 1e-9, 0xdead_beef).unwrap();
        let fnv = fnv1a32(b"example.com");
        let murmur = murmur3_32(b"example.com", 0xdead_beef);
        let widened: Vec<u64> = (0..filter.hash_count as u64)
            .map(|i| (fnv as u64 + i * murmur as u64) % filter.bit_count as u64)
            .collect();
        let wrapped = filter.indices("example.com");
        assert_ne!(wrapped.iter().map(|&x| x as u64).collect::<Vec<_>>(), widened);
        let mul_wrapped: Vec<u32> = (0..filter.hash_count)
            .map(|i| fnv.wrapping_add(i.wrapping_mul(murmur)) % filter.bit_count)
            .collect();
        assert_eq!(wrapped, mul_wrapped);
    }

    #[test]
    fn contains_edge_hash_counts() {
        let mut filter = BloomFilter::new(&["a"], 0.5, 7).unwrap();
        filter.hash_count = 0;
        filter.bits.fill(0);
        assert!(filter.contains("missing"));
        filter.insert("a");
        assert!(filter.bits.iter().all(|&b| b == 0));

        filter.hash_count = 1;
        filter.insert("a");
        let idx0 = fnv1a32(b"a") % filter.bit_count;
        assert!(filter.contains("a"));
        assert!(filter.contains_with_m("a", fastmod_m(filter.bit_count)));
        assert!(filter.bits[(idx0 / 8) as usize] & (1 << (idx0 % 8)) != 0);
    }

    #[test]
    fn www_is_dropped_from_keys_only_when_a_domain_remains() {
        assert_eq!(key("www.example.com"), "example.com");
        assert_eq!(key("www.com"), "www.com");
        assert_eq!(key("www.com/foo.js"), "www.com/foo.js");
        assert_eq!(key("www.facebook.com/tr"), "facebook.com/tr");
        assert_eq!(key("wwwexample.com"), "wwwexample.com");
    }

    #[test]
    fn reals_print_like_foundation() {
        assert_eq!(format_real(0.001), "0.001");
        assert_eq!(format_real(1e-5), "1e-05");
        assert_eq!(format_real(1e-8), "1e-08");
    }

    #[test]
    fn fastmod_matches_u32_rem_on_edges() {
        let xs = [
            0u32, 1, 2, 3, 7, 8, 9, 15, 16, 17, 143, 144, 145, 999, 1000,
            65_535, 65_536, 1_000_000, 60_000_000, 0x7fff_ffff, 0x8000_0000,
            u32::MAX - 2, u32::MAX - 1, u32::MAX,
        ];
        let ds = [
            1u32, 2, 3, 4, 5, 7, 8, 13, 16, 17, 31, 64, 127, 144, 256, 257,
            1024, 65_521, 65_536, 1_000_003, 60_000_000, 0x7fff_ffff, 0x8000_0000,
            u32::MAX - 1, u32::MAX,
        ];
        for d in ds {
            let m = fastmod_m(d);
            for x in xs {
                assert_eq!(fastmod(x, m, d), x % d, "x={x} d={d}");
            }
            for step in 0u32..512 {
                let x = step.wrapping_mul(2_654_435_761);
                assert_eq!(fastmod(x, m, d), x % d, "x={x} d={d}");
            }
        }
    }
}
