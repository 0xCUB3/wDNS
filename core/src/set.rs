//! Merging lists into one domain set, with suffix dedupe.

use crate::domain::{parents, suffixes};
use crate::grammar::{parse_list_cow_into, Report, Rule, RuleKind};
use std::collections::HashSet;

/// Block and allow names after dedupe, each sorted.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DomainSet {
    /// The name and its subdomains.
    pub block: Vec<String>,
    /// Subdomains only.
    pub block_subdomains: Vec<String>,
    /// The name and its subdomains are allowed.
    pub allow: Vec<String>,
    /// Entries dropped because a parent already covers them.
    pub covered: u64,
    /// Exact repeats across or within lists.
    pub duplicates: u64,
}

/// Streaming builder for `DomainSet` so callers can feed one list at a time
/// without holding every list's parsed `Vec<Rule>` in memory together.
#[derive(Default)]
pub struct DomainSetBuilder {
    block: HashSet<String>,
    subs: HashSet<String>,
    allow: HashSet<String>,
    total: u64,
}

impl DomainSetBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_list(&mut self, text: &str) -> Report {
        parse_list_cow_into(text, |domain, kind| {
            self.total += 1;
            let set = match kind {
                RuleKind::Block => &mut self.block,
                RuleKind::BlockSubdomains => &mut self.subs,
                RuleKind::Allow => &mut self.allow,
            };
            if !set.contains(domain.as_ref()) {
                set.insert(domain.into_owned());
            }
        })
    }

    pub fn finish(self) -> DomainSet {
        let unique = (self.block.len() + self.subs.len() + self.allow.len()) as u64;
        let mut block: Vec<String> = self.block.into_iter().collect();
        let mut subs: Vec<String> = self.subs.into_iter().collect();
        let mut allow: Vec<String> = self.allow.into_iter().collect();

        // A block covers itself and every subdomain; `*.p` covers every
        // subdomain of p. So a name is covered when any proper parent is in
        // either set, and `*.d` is also covered by a block of d itself.
        let (keep_block, keep_subs) = {
            let block_set: HashSet<&str> = block.iter().map(String::as_str).collect();
            let subs_set: HashSet<&str> = subs.iter().map(String::as_str).collect();
            let covered_by_parent =
                |name: &str| parents(name).any(|p| block_set.contains(p) || subs_set.contains(p));
            let kb: Vec<bool> = block.iter().map(|d| !covered_by_parent(d)).collect();
            let ks: Vec<bool> =
                subs.iter().map(|d| !block_set.contains(d.as_str()) && !covered_by_parent(d)).collect();
            (kb, ks)
        };
        // Allows dedupe only against other allows.
        let keep_allow = {
            let allow_set: HashSet<&str> = allow.iter().map(String::as_str).collect();
            allow.iter().map(|d| !parents(d).any(|p| allow_set.contains(p))).collect()
        };
        apply_keep(&mut block, keep_block);
        apply_keep(&mut subs, keep_subs);
        apply_keep(&mut allow, keep_allow);
        block.sort_unstable();
        subs.sort_unstable();
        allow.sort_unstable();
        let kept = (block.len() + subs.len() + allow.len()) as u64;
        DomainSet {
            block,
            block_subdomains: subs,
            allow,
            covered: unique - kept,
            duplicates: self.total - unique,
        }
    }
}

fn apply_keep(v: &mut Vec<String>, keep: Vec<bool>) {
    let mut i = 0;
    v.retain(|_| {
        let ok = keep[i];
        i += 1;
        ok
    });
}

impl DomainSet {
    pub fn from_rules<'a>(rules: impl IntoIterator<Item = &'a Rule>) -> DomainSet {
        let mut builder = DomainSetBuilder::new();
        for rule in rules {
            builder.total += 1;
            let set = match rule.kind {
                RuleKind::Block => &mut builder.block,
                RuleKind::BlockSubdomains => &mut builder.subs,
                RuleKind::Allow => &mut builder.allow,
            };
            if !set.contains(rule.domain.as_str()) {
                set.insert(rule.domain.clone());
            }
        }
        builder.finish()
    }
}

impl DomainSet {
    /// The entry that blocks `name`: the name or a parent, or a parent's
    /// `*.` rule, written as the list would.
    pub fn block_entry(&self, name: &str) -> Option<String> {
        if let Some(hit) = suffixes(name).find(|s| self.block.binary_search_by(|b| b.as_str().cmp(s)).is_ok()) {
            return Some(hit.to_string());
        }
        parents(name)
            .find(|p| self.block_subdomains.binary_search_by(|b| b.as_str().cmp(p)).is_ok())
            .map(|p| format!("*.{p}"))
    }

    /// The allow entry that covers `name`, the name or a parent.
    pub fn allow_entry(&self, name: &str) -> Option<String> {
        suffixes(name).find(|s| self.allow.binary_search_by(|a| a.as_str().cmp(s)).is_ok()).map(str::to_string)
    }
}

/// What each list says about one name: the entry that blocks it and the
/// entry that allows it, if any. For "which list blocks this?".
#[derive(Debug, Default, serde::Serialize, PartialEq, Eq)]
pub struct Explanation {
    pub id: String,
    pub block: Option<String>,
    pub allow: Option<String>,
}

/// One explanation per list that blocks or allows `name`, streamed line by
/// line so large lists never materialize a full `DomainSet`.
pub fn explain<'a>(name: &str, lists: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<Explanation> {
    let sufs: Vec<&str> = suffixes(name).collect();
    let best_idx = |cur: Option<usize>, cand: usize| Some(cur.map_or(cand, |c| c.min(cand)));
    lists
        .into_iter()
        .filter_map(|(id, text)| {
            let (mut b_idx, mut sub_idx, mut a_idx) = (None, None, None);
            parse_list_cow_into(text, |domain, kind| {
                if let Some(pos) = sufs.iter().position(|&s| s == domain.as_ref()) {
                    match kind {
                        RuleKind::Block => b_idx = best_idx(b_idx, pos),
                        RuleKind::BlockSubdomains if pos > 0 => sub_idx = best_idx(sub_idx, pos),
                        RuleKind::Allow => a_idx = best_idx(a_idx, pos),
                        _ => {}
                    }
                }
            });
            let block = b_idx
                .map(|i| sufs[i].to_string())
                .or_else(|| sub_idx.map(|i| format!("*.{}", sufs[i])));
            let allow = a_idx.map(|i| sufs[i].to_string());
            (block.is_some() || allow.is_some()).then(|| Explanation { id: id.to_string(), block, allow })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grammar::parse_list;

    #[test]
    fn explains_which_entry_blocks_or_allows() {
        let set = DomainSet::from_rules(&parse_list("ads.example.com\n*.wild.net\n@@||ok.ads.example.com^\n").rules);
        assert_eq!(set.block_entry("x.ads.example.com").as_deref(), Some("ads.example.com"));
        assert_eq!(set.block_entry("ads.example.com").as_deref(), Some("ads.example.com"));
        assert_eq!(set.block_entry("a.wild.net").as_deref(), Some("*.wild.net"));
        assert_eq!(set.block_entry("wild.net"), None);
        assert_eq!(set.block_entry("example.com"), None);
        assert_eq!(set.allow_entry("x.ok.ads.example.com").as_deref(), Some("ok.ads.example.com"));
        let e = explain("t.ads.example.com", [("a", "ads.example.com\n"), ("b", "other.org\n"), ("c", "@@||example.com^\n")]);
        assert_eq!(e.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(), ["a", "c"]);
        assert_eq!(e[1].allow.as_deref(), Some("example.com"));
    }

    #[test]
    fn drops_names_a_parent_covers() {
        let parsed = parse_list(
            "example.com\nsub.example.com\na.b.example.com\nexample.com\nother.org\n*.other.org\n*.wild.net\nx.wild.net\nwild.net.au\n",
        );
        let set = DomainSet::from_rules(&parsed.rules);
        assert_eq!(set.block, ["example.com", "other.org", "wild.net.au"]);
        assert_eq!(set.block_subdomains, ["wild.net"]);
        assert_eq!(set.covered, 4);
        assert_eq!(set.duplicates, 1);
    }

    #[test]
    fn subdomain_wildcard_keeps_its_apex_unblocked() {
        let set = DomainSet::from_rules(&parse_list("*.example.com\n").rules);
        assert!(set.block.is_empty());
        assert_eq!(set.block_subdomains, ["example.com"]);
    }

    #[test]
    fn allows_dedupe_only_against_allows() {
        let set = DomainSet::from_rules(&parse_list("@@||a.com^\n@@||x.a.com^\na.com\n").rules);
        assert_eq!(set.allow, ["a.com"]);
        assert_eq!(set.block, ["a.com"]);
    }

    #[test]
    fn builder_streams_multiple_lists_with_exact_counts() {
        let mut b = DomainSetBuilder::new();
        let r1 = b.add_list("example.com\n*.wild.net\n@@||ok.com^\n");
        let r2 = b.add_list("sub.example.com\nexample.com\nx.wild.net\n@@||a.ok.com^\n");
        assert_eq!(r1.accepted_total(), 3);
        assert_eq!(r2.accepted_total(), 4);
        let set = b.finish();
        assert_eq!(set.block, ["example.com"]);
        assert_eq!(set.block_subdomains, ["wild.net"]);
        assert_eq!(set.allow, ["ok.com"]);
        assert_eq!(set.covered, 3);
        assert_eq!(set.duplicates, 1);
    }
}
