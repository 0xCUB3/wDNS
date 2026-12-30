//! The shared database behind the iOS URL filter: one key per blocked
//! domain or `host/path` prefix across every catalog list (the superset), and
//! each list's own keys, from the same lists at the same version.
//!
//! The system checks a URL's host suffixes and path prefixes (stripping a
//! leading `www.`), so `example.com` covers its subdomains and paths, and
//! `example.com/ads` covers `example.com/ads/...`. A list rule that key
//! semantics can't express exactly is left out and counted, never widened:
//! - `*.x` (subdomains only): the key `x` would also block `x`.
//! - a block with an allowed name or subpath under it (`||x^` + `@@||cdn.x^`,
//!   or `||x^` + `@@||x/ok`, or `||x/ads` + `@@||x/ads/ok`): the broader key
//!   would block the allowed target.

use crate::bloom;
use crate::domain::{for_each_host_suffix_key, for_each_path_prefix, for_each_url_ancestor, for_each_url_parent};
use crate::grammar::{parse_url_list, UrlRuleKind};
use serde::Serialize;
use std::collections::{BTreeSet, HashSet};

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct ListKeys {
    pub id: String,
    /// Sorted, deduplicated against the list's own covering ancestors.
    pub keys: Vec<String>,
    /// Populated only for allow-only lists (`keys` is empty): sorted, deduplicated
    /// allow keys that iOS subtracts from selected block lists without adding to superset.
    pub allow: Vec<String>,
    /// `*.x` rules left out.
    pub subdomain_only: u64,
    /// Blocks left out because the list allows a name or subpath under them.
    pub allow_conflicts: u64,
    /// Whether any key in `keys` contains `/`.
    pub has_paths: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct Database {
    pub lists: Vec<ListKeys>,
    /// Every list's keys, sorted.
    pub superset: Vec<String>,
}

/// One list's keys (domains and exact `host/path` prefixes) from its text.
pub fn list_keys(id: &str, text: &str) -> ListKeys {
    let parsed = parse_url_list(text);
    let mut raw_blocks: HashSet<String> = HashSet::new();
    let mut raw_subdomains: HashSet<String> = HashSet::new();
    let mut allow: HashSet<String> = HashSet::new();
    for r in parsed.rules {
        let k = bloom::key(&r.key).to_string();
        match r.kind {
            UrlRuleKind::Block => {
                raw_blocks.insert(k);
            }
            UrlRuleKind::BlockSubdomains => {
                raw_subdomains.insert(k);
            }
            UrlRuleKind::Allow => {
                allow.insert(k);
            }
        }
    }
    // Complete product-lattice overlap index for allow rules:
    // - under: proper ancestors of any allow (block covers allow)
    // - allow_host_suffix: (h, P_a) for multi-label suffixes h of H_a (cross-overlap A)
    // - allow_path_prefix: (H_a, p) for path prefixes p of P_a (cross-overlap B)
    let mut under: HashSet<String> = HashSet::new();
    let mut allow_host_suffix: HashSet<String> = HashSet::new();
    let mut allow_path_prefix: HashSet<String> = HashSet::new();
    for a in &allow {
        for_each_url_parent(a, |p| {
            under.insert(p.to_string());
            false
        });
        for_each_host_suffix_key(a, |k| {
            allow_host_suffix.insert(k.to_string());
            false
        });
        for_each_path_prefix(a, |k| {
            allow_path_prefix.insert(k.to_string());
            false
        });
    }
    let mut surviving_blocks: HashSet<&str> = HashSet::with_capacity(raw_blocks.len());
    let mut allow_conflicts = 0u64;
    for b in &raw_blocks {
        if for_each_url_ancestor(b, |anc| allow.contains(anc)) {
            continue;
        }
        let overlaps = under.contains(b.as_str())
            || for_each_path_prefix(b, |p| allow_host_suffix.contains(p))
            || for_each_host_suffix_key(b, |h| allow_path_prefix.contains(h));
        if overlaps {
            allow_conflicts += 1;
            continue;
        }
        surviving_blocks.insert(b.as_str());
    }
    let mut keys: Vec<String> = surviving_blocks
        .iter()
        .copied()
        .filter(|b| !for_each_url_parent(b, |p| surviving_blocks.contains(p)))
        .map(str::to_string)
        .collect();
    keys.sort_unstable();
    keys.dedup();
    // Subdomain-only rules not already covered by a surviving block.
    let subdomain_only = raw_subdomains
        .iter()
        .filter(|s| !for_each_url_ancestor(s, |anc| surviving_blocks.contains(anc)))
        .count() as u64;
    let allow_keys = if keys.is_empty() && !allow.is_empty() {
        let mut a: Vec<String> = allow
            .iter()
            .filter(|k| !for_each_url_parent(k, |p| allow.contains(p)))
            .cloned()
            .collect();
        a.sort_unstable();
        a.dedup();
        a
    } else {
        Vec::new()
    };
    let has_paths = keys.iter().any(|k| k.contains('/'));
    ListKeys { id: id.to_string(), keys, allow: allow_keys, subdomain_only, allow_conflicts, has_paths }
}

/// The list of domains and `host/path` keys iPhones added (server/pir/submissions.py).
/// Each phone puts only its own in its filter, so every key stays distinct:
/// one phone's `example.com` must not stand in for another's `ads.example.com`
/// or `example.com/ads`, which that phone's filter holds alone.
pub const SUBMITTED: &str = "submitted";

/// Every blocked key (domain or `host/path`) as its own key, without folding
/// children into parents.
pub fn exact_keys(id: &str, text: &str) -> ListKeys {
    let mut keys: Vec<String> = parse_url_list(text)
        .rules
        .iter()
        .filter(|r| r.kind == UrlRuleKind::Block)
        .map(|r| bloom::key(&r.key).to_string())
        .collect();
    keys.sort_unstable();
    keys.dedup();
    let has_paths = keys.iter().any(|k| k.contains('/'));
    ListKeys { id: id.to_string(), keys, has_paths, ..Default::default() }
}

/// Apple's onboarding check looks this key up in the PIR database (value
/// 1). It isn't in `superset.txt` or any list, so no device's Bloom filter
/// holds it and it never blocks anything for users.
pub const APPLE_TEST_KEY: &str = "www.apple.com/url-filter-test";

/// One list's keys, using `exact_keys` for `SUBMITTED` and `list_keys` otherwise.
pub fn keys_for(id: &str, text: &str) -> ListKeys {
    if id == SUBMITTED { exact_keys(id, text) } else { list_keys(id, text) }
}

/// Builds a `Database` from already-extracted `ListKeys`.
pub fn from_list_keys(lists: Vec<ListKeys>) -> Database {
    let superset: BTreeSet<&str> = lists.iter().flat_map(|l| l.keys.iter().map(String::as_str)).collect();
    Database { superset: superset.into_iter().map(str::to_string).collect(), lists }
}

/// The superset and per-list keys from `(id, text)` pairs.
pub fn database<'a>(lists: impl IntoIterator<Item = (&'a str, &'a str)>) -> Database {
    from_list_keys(lists.into_iter().map(|(id, text)| keys_for(id, text)).collect())
}

/// The PIR database input in protobuf text format (`KeywordDatabase`, as
/// PIRProcessDatabase reads it): one row per key, value "1", plus Apple's
/// onboarding test key.
pub fn input_txtpb(superset: &[String]) -> String {
    let mut out = Vec::with_capacity(superset.len() * 40);
    write_input_txtpb(superset, &mut out).expect("writing to a Vec cannot fail");
    String::from_utf8(out).expect("keys are ASCII")
}

/// Writes `key` escaped for a protobuf text-format double-quoted string.
fn write_escaped_txtpb(key: &str, out: &mut impl std::io::Write) -> std::io::Result<()> {
    for b in key.bytes() {
        match b {
            b'\\' => out.write_all(b"\\\\")?,
            b'"' => out.write_all(b"\\\"")?,
            b'\n' => out.write_all(b"\\n")?,
            b'\r' => out.write_all(b"\\r")?,
            b'\t' => out.write_all(b"\\t")?,
            0x20..=0x7e => out.write_all(&[b])?,
            _ => write!(out, "\\{:03o}", b)?,
        }
    }
    Ok(())
}

/// `input_txtpb`, streamed to `out` so a 2.5M-key database never sits in one `String`.
pub fn write_input_txtpb(superset: &[String], out: &mut impl std::io::Write) -> std::io::Result<()> {
    out.write_all(b"rows: [\n")?;
    for (i, key) in superset.iter().map(String::as_str).chain([APPLE_TEST_KEY]).enumerate() {
        if i > 0 {
            out.write_all(b",\n")?;
        }
        out.write_all(b"  { keyword: \"")?;
        write_escaped_txtpb(key, out)?;
        out.write_all(b"\" value: \"1\" }")?;
    }
    out.write_all(b"\n]\n")
}

fn varint_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

fn write_varint(mut n: usize, out: &mut impl std::io::Write) -> std::io::Result<()> {
    let mut buf = [0u8; 10];
    let mut i = 0;
    while n >= 0x80 {
        buf[i] = (n as u8 & 0x7f) | 0x80;
        n >>= 7;
        i += 1;
    }
    buf[i] = n as u8;
    out.write_all(&buf[..=i])
}

/// Binary protobuf encoding of `KeywordDatabase`: field 1 repeated
/// `KeywordDatabaseRow` length-delimited `{ field 1: bytes keyword, field 2: bytes "1" }`,
/// plus `APPLE_TEST_KEY`.
pub fn write_input_binpb(superset: &[String], out: &mut impl std::io::Write) -> std::io::Result<()> {
    for key in superset.iter().map(String::as_str).chain([APPLE_TEST_KEY]) {
        let row_len = 1 + varint_len(key.len()) + key.len() + 3;
        out.write_all(&[0x0a])?;
        write_varint(row_len, out)?;
        out.write_all(&[0x0a])?;
        write_varint(key.len(), out)?;
        out.write_all(key.as_bytes())?;
        out.write_all(&[0x12, 0x01, b'1'])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_blocks_without_children_or_www() {
        let k = list_keys("t", "||ads.example.com^\n||x.ads.example.com^\n0.0.0.0 www.tracker.net\nexample.org\n");
        assert_eq!(k.keys, ["ads.example.com", "example.org", "tracker.net"]);
    }

    #[test]
    fn rules_keys_cant_express_are_left_out_and_counted() {
        let k = list_keys("t", "*.wild.com\n||cdn-parent.com^\n@@||img.cdn-parent.com^\n||gone.com^\n@@||gone.com^\n||kept.com^\n");
        assert_eq!(k.keys, ["kept.com"]);
        assert_eq!((k.subdomain_only, k.allow_conflicts), (1, 1));
    }

    #[test]
    fn submitted_domains_each_keep_their_own_key() {
        let db = database([(SUBMITTED, "example.com\nads.example.com\nwww.tracker.net\n*.wild.com\n")]);
        assert_eq!(db.lists[0].keys, ["ads.example.com", "example.com", "tracker.net"]);
        assert_eq!(db.superset, db.lists[0].keys);
        // Any other list still folds children into parents.
        assert_eq!(database([("a", "example.com\nads.example.com\n")]).lists[0].keys, ["example.com"]);
    }

    #[test]
    fn superset_is_the_union_and_keeps_both_parent_and_child() {
        let db = database([("a", "||example.com^\n"), ("b", "||ads.example.com^\n||other.net^\n")]);
        assert_eq!(db.superset, ["ads.example.com", "example.com", "other.net"]);
        assert_eq!(db.lists[1].keys, ["ads.example.com", "other.net"]);
        let txt = input_txtpb(&db.superset);
        assert!(txt.contains("{ keyword: \"other.net\" value: \"1\" }"));
        assert!(txt.contains("{ keyword: \"www.apple.com/url-filter-test\" value: \"1\" }"));
        assert_eq!(txt.matches("keyword").count(), 4);
        assert!(!db.superset.iter().any(|k| k == APPLE_TEST_KEY));
    }

    #[test]
    fn path_rules_dedupe_allow_conflicts_and_txtpb_escaping() {
        let k = list_keys(
            "t",
            "||facebook.com/tr^\n\
             ||facebook.com/tr/sub^\n\
             ||www.youtube.com/youtubei/v1/player/ad_break\n\
             ||example.com^\n\
             @@||example.com/ok\n\
             ||okhost.com/ads\n\
             @@||okhost.com^\n\
             ||mod.com/ads$third-party\n",
        );
        assert_eq!(k.keys, ["facebook.com/tr", "youtube.com/youtubei/v1/player/ad_break"]);
        assert_eq!(k.allow_conflicts, 1);

        let escaped = input_txtpb(&["a.com/x\"y\\z".to_string()]);
        assert!(escaped.contains("{ keyword: \"a.com/x\\\"y\\\\z\" value: \"1\" }"), "{escaped}");
    }

    #[test]
    fn allow_only_list_emits_allow_keys_without_bloating_superset() {
        let db = database([
            ("blocks", "||ads.example.com^\n||ref.example.org^\n"),
            ("allow", "@@||ref.example.org^\n@@||sub.ref.example.org^\n@@||www.ok.net^\n"),
        ]);
        assert_eq!(db.superset, ["ads.example.com", "ref.example.org"]);
        assert!(db.lists[0].allow.is_empty());
        assert_eq!(db.lists[1].keys.is_empty(), true);
        assert_eq!(db.lists[1].allow, ["ok.net", "ref.example.org"]);
        assert!(!db.lists[0].has_paths);
        assert!(!db.lists[1].has_paths);
    }

    #[test]
    fn list_keys_sets_has_paths_flag() {
        let domain_only = list_keys("d", "||ads.example.com^\n||tracker.net^\n");
        assert!(!domain_only.has_paths);
        let with_path = list_keys("p", "||example.com/ads^\n");
        assert!(with_path.has_paths);
        let exact_path = exact_keys("e", "example.com/pixel\n");
        assert!(exact_path.has_paths);
        let exact_domain = exact_keys("ed", "example.com\n");
        assert!(!exact_domain.has_paths);
        // Allow-only lists with path exceptions do not require path enumeration for block keys.
        let allow_path = list_keys("a", "@@||example.com/ok\n");
        assert!(!allow_path.has_paths);
    }

    #[test]
    fn write_input_binpb_emits_exact_protobuf_wire_bytes() {
        let long_key = format!("{}.com", "a".repeat(126)); // 130 bytes (2-byte varint)
        let mut bytes = Vec::new();
        write_input_binpb(&["a.com".to_string(), long_key.clone()], &mut bytes).unwrap();

        let mut expected = Vec::new();
        // Row 1: "a.com" (len 5), row_len = 1 + 1 + 5 + 3 = 10
        expected.extend_from_slice(&[0x0a, 10, 0x0a, 5]);
        expected.extend_from_slice(b"a.com");
        expected.extend_from_slice(&[0x12, 1, b'1']);
        // Row 2: long_key (len 130 = [0x82, 0x01]), row_len = 1 + 2 + 130 + 3 = 136 = [0x88, 0x01]
        expected.extend_from_slice(&[0x0a, 0x88, 0x01, 0x0a, 0x82, 0x01]);
        expected.extend_from_slice(long_key.as_bytes());
        expected.extend_from_slice(&[0x12, 1, b'1']);
        // Row 3: APPLE_TEST_KEY (len 29), row_len = 1 + 1 + 29 + 3 = 34
        assert_eq!(APPLE_TEST_KEY.len(), 29);
        expected.extend_from_slice(&[0x0a, 34, 0x0a, 29]);
        expected.extend_from_slice(APPLE_TEST_KEY.as_bytes());
        expected.extend_from_slice(&[0x12, 1, b'1']);

        assert_eq!(bytes, expected);
    }
}
