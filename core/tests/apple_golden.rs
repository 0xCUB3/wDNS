//! Byte-for-byte goldens against Apple's Bloom filter code.
//!
//! `sample_bloom_filter.plist` is the file Apple ships in the SimpleURLFilter
//! sample, written by BloomFilterTool from `sample_input_urls.txt`. The other
//! plists come from Apple's SwiftBloomFilter sources compiled by
//! `tools/apple-golden/generate.sh` at fixed seeds.

use std::path::Path;
use wdns_core::bloom::BloomFilter;

fn fixture(name: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/apple").join(name)).unwrap()
}

fn value<'a>(plist: &'a str, key: &str) -> &'a str {
    let after = &plist[plist.find(&format!("<key>{key}</key>")).unwrap()..];
    let open = after[after.find("</key>").unwrap() + 6..].trim_start();
    let start = open.find('>').unwrap() + 1;
    let end = start + open[start..].find('<').unwrap();
    let after = open;
    &after[start..end]
}

fn lines(text: &str) -> Vec<String> {
    text.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect()
}

fn check(input: &str, plist: &str) {
    let expected = fixture(plist);
    let seed: u32 = value(&expected, "murmurSeed").parse().unwrap();
    let tolerance: f64 = value(&expected, "falsePositiveTolerance").parse().unwrap();
    let items = lines(&fixture(input));
    let filter = BloomFilter::new(&items, tolerance, seed).unwrap();
    assert_eq!(filter.to_plist(), expected, "{plist}");
    assert!(items.iter().all(|i| filter.contains(i)));
}

#[test]
fn matches_the_plist_bloomfiltertool_shipped_in_apples_sample() {
    check("sample_input_urls.txt", "sample_bloom_filter.plist");
}

#[test]
fn matches_swiftbloomfilter_at_low_tolerances() {
    check("domains_2000_p1e-5.txt", "domains_2000_p1e-5.plist");
    check("domains_2000_p1e-8.txt", "domains_2000_p1e-8.plist");
}

#[test]
fn matches_swiftbloomfilter_on_punycode_and_odd_labels() {
    check("idn_p0.001.txt", "idn_p0.001.plist");
}
