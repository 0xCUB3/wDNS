//! Two-tier offline compiler for iOS `NEURLFilter` `host/path` keys.
//!
//! - Tier A (static): extracts unmodified exact `||host/path` rules from
//!   GPL-3.0 filter lists (EasyList, EasyPrivacy, AdGuard, uAssets, curated
//!   iOS SDK paths) and validates them negatively against static `@@` rules,
//!   `path-exceptions.txt`, and any crawl observations.
//! - Tier B (inductive tainted-trie collapse): ingests crawl observations
//!   (HTTP Archive mobile CrUX or Playwright-WebKit) labeled by a full adblock
//!   engine, builds a per-host path trie capped at `MAX_URL_PATH_SEGMENTS`,
//!   propagates taint upward from exceptions/allowed siblings/main documents,
//!   and calls `policy::collapse_decide` (proven with gdp-wired) to collapse
//!   observed blocked children like `example.com/ads/1234`, `example.com/ads/5678`
//!   into a single predictive prefix `example.com/ads`.

use crate::bloom;
use crate::domain::{
    for_each_host_suffix_key, for_each_path_prefix, for_each_url_ancestor, for_each_url_parent,
    is_valid_path_byte, normalize_url_key, split_url_key, MAX_URL_PATH_SEGMENTS,
};
use crate::grammar::{parse_url_list, UrlRuleKind};
use crate::policy::{collapse_decide, Collapse, CollapseSignals};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use xxhash_rust::xxh3::xxh3_64;

/// Terminal path segments that inductive Tier B collapsing must never stop at
/// (collapsing *below* them, e.g. `/api/v1/ads`, is still allowed).
const PROTECTED_SEGMENTS: &[&str] = &[
    // Infrastructure / bundling
    "api", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "static", "assets", "cdn",
    "js", "css", "img", "images", "media", "content", "data", "files", "public", "uploads",
    "shared", "lib", "dist", "build", "bundles", "chunks", "_next", "_nuxt", "wp-content",
    "wp-includes", "wp-json", "graphql", "gql", "rpc", "rest", "ajax", "proxy", "edge",
    // Auth / commerce / core app routes
    "auth", "oauth", "oauth2", "login", "sso", "session", "checkout", "cart", "pay", "payment",
    "billing", "account", "user", "users", "profile", "settings", "search", "feed", "embed",
    "player", "video", "stream", "live", "download", "app", "web", "mobile", "ios",
    // Context-colliding English nouns (shipping, music, events, shorteners, boot config)
    "track", "tracking", "tracks", "event", "events", "pixel", "click", "go", "out", "redirect",
    "link", "log", "logs", "report", "reports", "stats", "status", "health", "config", "init",
];

/// High-signal ad/telemetry segment names that qualify for the lower dynamic-child
/// collapse threshold (>= 3 high-entropy dynamic children).
const AD_TELEMETRY_SEGMENTS: &[&str] = &[
    "ads", "ad", "adserver", "adservice", "adsystem", "adunit", "adnw", "adnw_request",
    "pagead", "prebid", "telemetry", "metrics", "beacon", "beacons", "collect", "log_event",
    "logging_client_events", "sponsored", "impressions", "impression", "ad_break", "network_ads",
    "network_ads_common", "injected_story_units", "paid_ads", "adparams", "getvideoads",
    "ad-logic", "gampad", "safeframe", "adframe", "doubleclick", "adsense", "conversions",
    "conversion", "scribe", "jot", "attribution", "onecollector", "firelog", "perfmetrics",
    "request_promo.json", "tscp-serving", "sensorcollect", "platform-telemetry", "brandlift.php",
    "adsct", "bidding", "bidrequest",
];

/// Minimum distinct blocked immediate children for general Tier B collapse.
const MIN_INDUCTIVE_CHILDREN: usize = 5;
/// Minimum distinct pages/sites for general Tier B collapse.
const MIN_DISTINCT_PAGES: usize = 2;
/// Minimum distinct high-entropy dynamic children under an ad/telemetry segment.
const MIN_DYNAMIC_AD_CHILDREN: usize = 3;

/// One crawl observation line (from HTTP Archive or Playwright-WebKit).
#[derive(Debug, Clone)]
pub struct Observation<'a> {
    pub url: &'a str,
    pub page_host: &'a str,
    pub is_main_doc: bool,
    pub is_large_html: bool,
    pub blocked: bool,
    pub excepted: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct CompileReport {
    pub total_emitted: usize,
    pub tier_a_emitted: usize,
    pub tier_b_collapsed: usize,
    pub tainted_dropped: usize,
    pub protected_skipped: usize,
    pub leaves_pruned: usize,
    pub crawl_rows_ingested: u64,
    pub by_depth: BTreeMap<usize, usize>,
}

#[derive(Debug, Default)]
pub struct CompiledPaths {
    pub keys: Vec<String>,
    pub report: CompileReport,
}

#[derive(Default)]
struct TrieNode {
    static_anchored: bool,
    static_tainted: bool,
    blocked_hits: u32,
    allowed_hits: u32,
    main_doc_or_html: bool,
    excepted_hits: u32,
    /// Distinct initiating page hosts, capped at 8 to bound memory.
    pages: Vec<String>,
    /// Immediate child segments seen in blocked URLs (for fan-out / entropy checks).
    blocked_child_names: HashSet<String>,
    children: BTreeMap<String, TrieNode>,
}

impl TrieNode {
    fn record_page(&mut self, page: &str) {
        if self.pages.len() < 8 && !page.is_empty() && !self.pages.iter().any(|p| p == page) {
            self.pages.push(page.to_string());
        }
    }
}

/// Stateful compiler accumulating Tier A lists, exceptions, and optional crawl rows.
const FLAG_MAIN_HTML: u8 = 1;
const FLAG_ALLOWED: u8 = 2;
const FLAG_EXCEPTED: u8 = 4;

#[derive(Default)]
pub struct UrlCompiler {
    hosts: BTreeMap<String, TrieNode>,
    exact_allows: HashSet<String>,
    ancestor_taints: HashSet<String>,
    host_suffix_taints: HashSet<String>,
    path_prefix_taints: HashSet<String>,
    stem_allows: HashMap<String, Vec<String>>,
    crawl_flags: HashMap<u64, u8>,
    crawl_rows: u64,
}

impl UrlCompiler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a filter list (EasyList, EasyPrivacy, AdGuard, uBO, or curated paths).
    /// Unmodified exact `host/path` blocks become Tier A candidates; all `@@` rules
    /// (including ones with `$` modifiers) become conservative static taints.
    pub fn add_filter_list(&mut self, text: &str) {
        let parsed = parse_url_list(text);
        for rule in parsed.rules {
            let key = bloom::key(&rule.key).to_string();
            match rule.kind {
                UrlRuleKind::Allow => {
                    self.add_taint(&key);
                    if rule.prefix_stem {
                        if let Some((parent, stem)) = key.rsplit_once('/') {
                            self.stem_allows
                                .entry(parent.to_string())
                                .or_default()
                                .push(stem.to_string());
                        }
                    }
                }
                UrlRuleKind::Block if rule.is_path => self.add_tier_a(&key),
                _ => {}
            }
        }
    }

    /// Adds an exception file (one domain or `host/path` prefix per line; `#` or `!` comments).
    pub fn add_exceptions(&mut self, text: &str) {
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }
            if let Ok(norm) = normalize_url_key(line) {
                self.add_taint(bloom::key(&norm));
            }
        }
    }

    /// Records an exception key: taints itself + all descendants (via `exact_allows`)
    /// and taints every proper multi-label ancestor node (via `ancestor_taints`), without
    /// spilling sideways onto sibling branches or bare TLDs.
    pub fn add_taint(&mut self, key: &str) {
        let k = bloom::key(key);
        self.exact_allows.insert(k.to_string());
        for_each_url_parent(k, |p| {
            if split_url_key(p).0.contains('.') {
                self.ancestor_taints.insert(p.to_string());
            }
            false
        });
        for_each_host_suffix_key(k, |h| {
            if split_url_key(h).0.contains('.') {
                self.host_suffix_taints.insert(h.to_string());
            }
            false
        });
        if k.contains('/') {
            for_each_path_prefix(k, |p| {
                if p.contains('/') {
                    self.path_prefix_taints.insert(p.to_string());
                }
                false
            });
        }
    }

    fn add_tier_a(&mut self, key: &str) {
        let (host, Some(path)) = split_url_key(key) else {
            return;
        };
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segs.is_empty() || segs.len() > MAX_URL_PATH_SEGMENTS {
            return;
        }
        let mut node = self.hosts.entry(host.to_string()).or_default();
        for seg in segs {
            node = node.children.entry(seg.to_string()).or_default();
        }
        node.static_anchored = true;
    }

    /// Ingests one crawl observation (e.g. from HTTP Archive or Playwright-WebKit).
    pub fn observe(&mut self, obs: Observation<'_>) {
        self.crawl_rows += 1;
        // Strip scheme, query, fragment to normalize the URL's host + path segments.
        let raw = obs
            .url
            .trim()
            .strip_prefix("https://")
            .or_else(|| obs.url.trim().strip_prefix("http://"))
            .unwrap_or(obs.url.trim());
        let no_frag = raw.split('#').next().unwrap_or(raw);
        let no_query = no_frag.split('?').next().unwrap_or(no_frag);
        let Some((host_raw, path_raw)) = no_query.split_once('/') else {
            return;
        };
        let host_no_port = host_raw.split(':').next().unwrap_or(host_raw);
        let Ok(host_norm) = crate::domain::normalize(host_no_port) else {
            return;
        };
        let host = bloom::key(&host_norm);
        let mut flags = 0u8;
        if obs.is_main_doc || obs.is_large_html {
            flags |= FLAG_MAIN_HTML;
        }
        if obs.excepted {
            flags |= FLAG_EXCEPTED;
        } else if !obs.blocked {
            flags |= FLAG_ALLOWED;
        }
        let is_valid_seg = |s: &str| {
            s != "." && s != ".." && s.bytes().all(is_valid_path_byte)
        };

        // Record non-blocked / excepted / main-doc prefixes order-independently in a
        // compact hash table so CSV row order never affects safety.
        if flags != 0 {
            let mut prefix = String::with_capacity(host.len() + path_raw.len().min(96) + 1);
            prefix.push_str(host);
            for seg in path_raw.split('/').filter(|s| !s.is_empty()).take(MAX_URL_PATH_SEGMENTS) {
                if !is_valid_seg(seg) {
                    break;
                }
                prefix.push('/');
                for b in seg.bytes() {
                    prefix.push(b.to_ascii_lowercase() as char);
                }
                *self.crawl_flags.entry(xxh3_64(prefix.as_bytes())).or_insert(0) |= flags;
            }
        }

        // Only allocate trie nodes for blocked hits (or hosts already present).
        if !obs.blocked && !self.hosts.contains_key(host) {
            return;
        }
        let segs: Vec<String> = path_raw
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .collect();
        if segs.is_empty() {
            return;
        }
        let page_norm = crate::domain::normalize(obs.page_host).ok();
        let page_ref = page_norm.as_deref().unwrap_or(obs.page_host);
        let host_node = self.hosts.entry(host.to_string()).or_default();
        let depth_cap = segs.len().min(MAX_URL_PATH_SEGMENTS);
        let mut cur = host_node;
        for (i, seg) in segs.iter().take(depth_cap).enumerate() {
            if !is_valid_seg(seg) {
                break;
            }
            cur = cur.children.entry(seg.clone()).or_default();
            if obs.is_main_doc || obs.is_large_html {
                cur.main_doc_or_html = true;
            }
            if obs.excepted {
                cur.excepted_hits = cur.excepted_hits.saturating_add(1);
            } else if obs.blocked {
                cur.blocked_hits = cur.blocked_hits.saturating_add(1);
                cur.record_page(page_ref);
                if let Some(next_seg) = segs.get(i + 1) {
                    if cur.blocked_child_names.len() < 64 {
                        cur.blocked_child_names.insert(next_seg.clone());
                    }
                }
            } else {
                cur.allowed_hits = cur.allowed_hits.saturating_add(1);
            }
        }
    }

    /// Ingests a TSV stream of crawl observations:
    /// `url\tpage_host\tis_main_doc(0|1)\tis_large_html(0|1)\tblocked(0|1)\texcepted(0|1)`
    pub fn observe_tsv(&mut self, reader: impl std::io::BufRead) -> std::io::Result<u64> {
        let mut count = 0u64;
        for line in reader.lines() {
            let line = line?;
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut cols = line.split('\t');
            let (Some(url), Some(page), Some(main_doc), Some(html), Some(blocked), Some(excepted)) = (
                cols.next(),
                cols.next(),
                cols.next(),
                cols.next(),
                cols.next(),
                cols.next(),
            ) else {
                continue;
            };
            self.observe(Observation {
                url,
                page_host: page,
                is_main_doc: main_doc == "1",
                is_large_html: html == "1",
                blocked: blocked == "1",
                excepted: excepted == "1",
            });
            count += 1;
        }
        Ok(count)
    }

    /// Runs the two-pass bottom-up tainted-trie collapse and returns the compiled keys.
    pub fn finish(mut self) -> CompiledPaths {
        let mut report = CompileReport { crawl_rows_ingested: self.crawl_rows, ..Default::default() };
        let mut emitted: Vec<String> = Vec::new();

        // Pass 1: apply complete product-lattice taints + order-independent crawl flags.
        let taints = TaintSets {
            exact_allows: std::mem::take(&mut self.exact_allows),
            ancestor_taints: std::mem::take(&mut self.ancestor_taints),
            host_suffix_taints: std::mem::take(&mut self.host_suffix_taints),
            path_prefix_taints: std::mem::take(&mut self.path_prefix_taints),
            stem_allows: std::mem::take(&mut self.stem_allows),
            crawl_flags: std::mem::take(&mut self.crawl_flags),
        };
        for (host, root) in &mut self.hosts {
            apply_taints(host, 0, root, &taints);
        }

        // Pass 2: bottom-up post-order taint propagation and collapse via `policy::collapse_decide`.
        for (host, root) in &self.hosts {
            let mut host_emitted = Vec::new();
            walk_collapse(host, "", 0, root, &mut host_emitted, &mut report);
            emitted.extend(host_emitted);
        }

        // Final cross-host ancestor dedupe (e.g. if `example.com/ads` and `sub.example.com/ads`
        // both emitted, `example.com/ads` already covers `sub.example.com/ads` on iOS 27).
        let set: HashSet<String> = emitted.iter().cloned().collect();
        let mut keys: Vec<String> = emitted
            .into_iter()
            .filter(|k| !for_each_url_parent(k, |p| set.contains(p)))
            .collect();
        keys.sort_unstable();
        keys.dedup();
        report.total_emitted = keys.len();
        for k in &keys {
            if let (_, Some(p)) = split_url_key(k) {
                let d = p.split('/').count();
                *report.by_depth.entry(d).or_insert(0) += 1;
            }
        }
        CompiledPaths { keys, report }
    }
}

struct TaintSets {
    exact_allows: HashSet<String>,
    ancestor_taints: HashSet<String>,
    host_suffix_taints: HashSet<String>,
    path_prefix_taints: HashSet<String>,
    stem_allows: HashMap<String, Vec<String>>,
    crawl_flags: HashMap<u64, u8>,
}

fn apply_taints(prefix: &str, depth: usize, node: &mut TrieNode, taints: &TaintSets) {
    if depth > 0 {
        if let Some(&flags) = taints.crawl_flags.get(&xxh3_64(prefix.as_bytes())) {
            if flags & FLAG_MAIN_HTML != 0 {
                node.main_doc_or_html = true;
            }
            if flags & FLAG_ALLOWED != 0 {
                node.allowed_hits = node.allowed_hits.saturating_add(1);
            }
            if flags & FLAG_EXCEPTED != 0 {
                node.excepted_hits = node.excepted_hits.saturating_add(1);
            }
        }
        let stem_hit = prefix.rsplit_once('/').is_some_and(|(parent, last_seg)| {
            for_each_host_suffix_key(parent, |h_parent| {
                taints
                    .stem_allows
                    .get(h_parent)
                    .is_some_and(|stems| stems.iter().any(|s| last_seg.starts_with(s.as_str())))
            })
        });
        if stem_hit
            || taints.ancestor_taints.contains(prefix)
            || for_each_url_ancestor(prefix, |anc| taints.exact_allows.contains(anc))
            || for_each_path_prefix(prefix, |p| taints.host_suffix_taints.contains(p))
            || for_each_host_suffix_key(prefix, |h| taints.path_prefix_taints.contains(h))
        {
            node.static_tainted = true;
        }
    }
    if depth >= MAX_URL_PATH_SEGMENTS {
        return;
    }
    for (seg, child) in &mut node.children {
        let next = format!("{prefix}/{seg}");
        apply_taints(&next, depth + 1, child, taints);
    }
}

/// Post-order walk returning `(subtree_tainted, subtree_main_doc_or_html, subtree_allowed_hits)`.
fn walk_collapse(
    prefix: &str,
    last_seg: &str,
    depth: usize,
    node: &TrieNode,
    out: &mut Vec<String>,
    report: &mut CompileReport,
) -> (bool, bool, bool) {
    let mut child_emitted: Vec<String> = Vec::new();
    let mut any_child_tainted = false;
    let mut any_child_main_html = false;
    let mut any_child_allowed = false;

    for (seg, child) in &node.children {
        let next = format!("{prefix}/{seg}");
        let (ct, cm, ca) = walk_collapse(&next, seg, depth + 1, child, &mut child_emitted, report);
        any_child_tainted |= ct;
        any_child_main_html |= cm;
        any_child_allowed |= ca;
    }

    let main_doc_or_html = node.main_doc_or_html || any_child_main_html;
    let allowed_ignoring_query = node.allowed_hits > 0 || any_child_allowed;
    let tainted = node.static_tainted || node.excepted_hits > 0 || any_child_tainted;

    if depth == 0 {
        out.extend(child_emitted);
        return (tainted, main_doc_or_html, allowed_ignoring_query);
    }

    let protected = is_protected_segment(last_seg);
    let fanout_children = node.blocked_child_names.len().max(node.children.len());
    let dynamic_children = node
        .blocked_child_names
        .iter()
        .filter(|s| is_dynamic_token(s))
        .count();
    let inductive_fanout = fanout_children >= MIN_INDUCTIVE_CHILDREN
        && node.pages.len() >= MIN_DISTINCT_PAGES
        && (is_ad_telemetry_segment(last_seg)
            || (fanout_children > 0 && dynamic_children * 10 >= fanout_children * 7));
    let dynamic_ad_children = is_ad_telemetry_segment(last_seg)
        && dynamic_children >= MIN_DYNAMIC_AD_CHILDREN
        && node.pages.len() >= MIN_DISTINCT_PAGES;

    let signals = CollapseSignals {
        valid_depth: (1..=MAX_URL_PATH_SEGMENTS).contains(&depth),
        tainted,
        protected_segment: protected,
        static_anchored: node.static_anchored,
        inductive_fanout,
        dynamic_ad_children,
        main_doc_or_html,
        allowed_ignoring_query,
    };

    match collapse_decide(signals) {
        Collapse::KeepTierA => {
            report.tier_a_emitted += 1;
            out.push(prefix.to_string());
        }
        Collapse::CollapseTierB => {
            report.tier_b_collapsed += 1;
            out.push(prefix.to_string());
        }
        Collapse::Drop => {
            if node.static_anchored && (tainted || main_doc_or_html || allowed_ignoring_query) {
                report.tainted_dropped += 1;
            } else if !node.static_anchored
                && protected
                && !tainted
                && !main_doc_or_html
                && !allowed_ignoring_query
                && (inductive_fanout || dynamic_ad_children)
            {
                report.protected_skipped += 1;
            } else if !node.static_anchored
                && node.blocked_hits > 0
                && node.children.is_empty()
                && is_dynamic_token(last_seg)
            {
                report.leaves_pruned += 1;
            }
            // Keep any safe, untainted descendant prefixes ("sibling salvage").
            out.extend(child_emitted);
        }
    }

    (tainted, main_doc_or_html, allowed_ignoring_query)
}

pub fn is_protected_segment(seg: &str) -> bool {
    seg.len() <= 1 || PROTECTED_SEGMENTS.contains(&seg)
}

pub fn is_ad_telemetry_segment(seg: &str) -> bool {
    AD_TELEMETRY_SEGMENTS.contains(&seg)
}

/// Detects generated IDs, UUIDs, hex/base64 hashes, creative sizes (`300x250`),
/// and cache-busted filenames (`ad-9f3a2c1b.js`) so inductive collapsing knows
/// children are generated tokens rather than hand-named app routes.
pub fn is_dynamic_token(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    // Pure digits (numeric IDs, timestamps, years/months)
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // Creative size like 300x250 or 728x90
    if let Some((w, h)) = seg.split_once('x') {
        if (2..=4).contains(&w.len())
            && (2..=4).contains(&h.len())
            && w.bytes().all(|b| b.is_ascii_digit())
            && h.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    // UUID (36 chars with hyphens at 8,13,18,23)
    if seg.len() == 36
        && seg.as_bytes()[8] == b'-'
        && seg.as_bytes()[13] == b'-'
        && seg.as_bytes()[18] == b'-'
        && seg.as_bytes()[23] == b'-'
        && seg.bytes().filter(|&b| b != b'-').all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    // Pure hex hash >= 8 chars
    if seg.len() >= 8 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // Cache-busted asset filename: `foo-9a3f2b1c.js` or `pixel_123456.gif`
    if let Some((stem, ext)) = seg.rsplit_once('.') {
        if matches!(ext, "js" | "gif" | "png" | "webp" | "jpg" | "jpeg" | "json") {
            if let Some((_, tail)) = stem.rsplit_once(['-', '_', '.']) {
                if tail.len() >= 6 && tail.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_a_extracts_clean_paths_and_respects_exceptions() {
        let mut c = UrlCompiler::new();
        c.add_filter_list(
            "||youtube.com/youtubei/v1/player/ad_break\n\
             ||facebook.com/tr^\n\
             ||facebook.com/tr$third-party\n\
             ||example.com/ads/v1\n\
             ||example.com/other_ads\n\
             @@||example.com/ads/v1/ok$script\n\
             ||ok.test/pixel\n\
             @@||ok.test^\n",
        );
        let out = c.finish();
        assert!(out.keys.contains(&"youtube.com/youtubei/v1/player/ad_break".to_string()));
        assert!(out.keys.contains(&"facebook.com/tr".to_string()));
        // Sibling branch on the same host stays clean even when another subpath has @@!
        assert!(out.keys.contains(&"example.com/other_ads".to_string()));
        // example.com/ads/v1 is tainted by @@||example.com/ads/v1/ok
        assert!(!out.keys.contains(&"example.com/ads/v1".to_string()));
        // ok.test/pixel is tainted by @@||ok.test^
        assert!(!out.keys.contains(&"ok.test/pixel".to_string()));
    }

    #[test]
    fn bare_subdomain_exception_taints_ancestor_host_path_only() {
        let mut c = UrlCompiler::new();
        c.add_filter_list(
            "||example.com/ads^\n\
             ||other.com/ads^\n\
             ||b.example.com/ads^\n\
             @@||sub.example.com^\n\
             @@||a.example.com^\n",
        );
        let out = c.finish();
        assert!(!out.keys.contains(&"example.com/ads".to_string()));
        assert!(out.keys.contains(&"other.com/ads".to_string()));
        assert!(out.keys.contains(&"b.example.com/ads".to_string()));
    }

    #[test]
    fn tier_b_collapses_dynamic_ad_children_but_never_protected_segments() {
        let mut c = UrlCompiler::new();
        for id in ["1001", "1002", "1003"] {
            c.observe(Observation {
                url: &format!("https://news.example.com/ads/{id}"),
                page_host: "site1.test",
                is_main_doc: false,
                is_large_html: false,
                blocked: true,
                excepted: false,
            });
        }
        c.observe(Observation {
            url: "https://news.example.com/ads/1004",
            page_host: "site2.test",
            is_main_doc: false,
            is_large_html: false,
            blocked: true,
            excepted: false,
        });
        // Protected segment /track must NOT collapse even with 6 blocked children.
        for id in 1..=6 {
            c.observe(Observation {
                url: &format!("https://ups.example.com/track/{id}"),
                page_host: if id % 2 == 0 { "a.test" } else { "b.test" },
                is_main_doc: false,
                is_large_html: false,
                blocked: true,
                excepted: false,
            });
        }
        let out = c.finish();
        assert_eq!(out.keys, ["news.example.com/ads"]);
        assert_eq!(out.report.tier_b_collapsed, 1);
        assert_eq!(out.report.protected_skipped, 1);
    }

    #[test]
    fn allowed_sibling_taints_parent_and_salvages_safe_branch() {
        let mut c = UrlCompiler::new();
        for id in ["11", "22", "33", "44"] {
            c.observe(Observation {
                url: &format!("https://cdn.example.com/static/ads/{id}"),
                page_host: if id == "11" { "p1.test" } else { "p2.test" },
                is_main_doc: false,
                is_large_html: false,
                blocked: true,
                excepted: false,
            });
        }
        // Benign sibling under /static taints /static, but /static/ads stays clean.
        c.observe(Observation {
            url: "https://cdn.example.com/static/app.js",
            page_host: "p1.test",
            is_main_doc: false,
            is_large_html: false,
            blocked: false,
            excepted: false,
        });
        let out = c.finish();
        assert_eq!(out.keys, ["cdn.example.com/static/ads"]);
    }

    #[test]
    fn scoped_allows_stem_allows_cross_overlap_and_row_order_are_safe() {
        // 1. Scoped $domain= / $app= path exceptions and prefix-stem allows taint safely.
        let mut c = UrlCompiler::new();
        c.add_filter_list(
            "||google.com/pagead
             @@||google.com/pagead/x$domain=a.com
             ||example.com/ads/x
             @@||sub.example.com/ads
             ||stem.example.com/ads
             ||stem.example.com/pixel
             @@||stem.example.com/ad
",
        );
        let out = c.finish();
        assert!(!out.keys.contains(&"google.com/pagead".to_string()));
        assert!(!out.keys.contains(&"example.com/ads/x".to_string()));
        assert!(!out.keys.contains(&"stem.example.com/ads".to_string()));
        assert!(out.keys.contains(&"stem.example.com/pixel".to_string()));

        // 2. Allowed/main-doc row arriving BEFORE blocked rows still blocks collapse.
        let mut c2 = UrlCompiler::new();
        c2.observe(Observation {
            url: "https://cdn.example.com/static/ads/benign.js",
            page_host: "p1.test",
            is_main_doc: false,
            is_large_html: false,
            blocked: false,
            excepted: false,
        });
        for id in ["11", "22", "33", "44"] {
            c2.observe(Observation {
                url: &format!("https://cdn.example.com/static/ads/{id}"),
                page_host: if id == "11" { "p1.test" } else { "p2.test" },
                is_main_doc: false,
                is_large_html: false,
                blocked: true,
                excepted: false,
            });
        }
        // Invalid path bytes like '|' must not be emitted.
        for id in ["101", "102", "103", "104"] {
            c2.observe(Observation {
                url: &format!("https://bad.example.com/a|b/ads/{id}"),
                page_host: if id == "101" { "p1.test" } else { "p2.test" },
                is_main_doc: false,
                is_large_html: false,
                blocked: true,
                excepted: false,
            });
        }
        let out2 = c2.finish();
        assert!(out2.keys.is_empty(), "got unexpected keys: {:?}", out2.keys);
    }
}
