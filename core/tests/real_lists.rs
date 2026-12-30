//! Real lists, from core/.cache/lists (scripts/fetch-lists.sh). Ignored by
//! default because they need the network once:
//!
//!   scripts/fetch-lists.sh
//!   cargo test --release --test real_lists -- --ignored --nocapture
//!
//! Prints counts per accept, ignore and reject reason and writes them to
//! .cache/real-lists-report.json.

use std::collections::BTreeMap;
use std::path::PathBuf;
use wdns_core::grammar::{parse_list, ParsedList};
use wdns_core::set::DomainSet;

fn cache() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".cache")
}

fn load(name: &str) -> ParsedList {
    let path = cache().join("lists").join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}. Run scripts/fetch-lists.sh", path.display()));
    parse_list(&String::from_utf8_lossy(&bytes))
}

const LISTS: [&str; 8] = [
    "hagezi-pro.adblock.txt",
    "hagezi-pro.wildcard.txt",
    "hagezi-ultimate.adblock.txt",
    "hagezi-ultimate.onlydomains.txt",
    "hagezi-ultimate.dnsmasq.txt",
    "oisd-big.adblock.txt",
    "oisd-big.dnsmasq.txt",
    "stevenblack.hosts.txt",
];

#[test]
#[ignore = "needs scripts/fetch-lists.sh"]
fn real_lists_report() {
    let mut parsed: BTreeMap<&str, ParsedList> = BTreeMap::new();
    let mut json = serde_json::Map::new();
    for name in LISTS {
        let list = load(name);
        let set = DomainSet::from_rules(&list.rules);
        println!(
            "{name:34} accepted {:>8} rejected {:>6} ignored {:>6} | after dedupe: block {:>8} subdomains-only {:>8} allow {:>5} covered {:>6}",
            list.report.accepted_total(),
            list.report.rejected_total(),
            list.report.ignored.values().sum::<u64>(),
            set.block.len(),
            set.block_subdomains.len(),
            set.allow.len(),
            set.covered,
        );
        println!("    accepted {:?}", list.report.accepted);
        println!("    ignored  {:?}", list.report.ignored);
        if !list.report.rejected.is_empty() {
            println!("    rejected {:?}", list.report.rejected);
            println!("    samples  {:?}", list.report.rejected_samples);
        }
        json.insert(
            name.into(),
            serde_json::json!({
                "report": list.report,
                "block": set.block.len(),
                "block_subdomains": set.block_subdomains.len(),
                "allow": set.allow.len(),
                "covered": set.covered,
                "duplicates": set.duplicates,
            }),
        );
        parsed.insert(name, list);
    }

    let set = |name: &str| DomainSet::from_rules(&parsed[name].rules);

    // The same list in different syntaxes is the same domain set.
    let ultimate = set("hagezi-ultimate.adblock.txt");
    assert!(ultimate.block.len() > 100_000);
    assert_eq!(ultimate, set("hagezi-ultimate.onlydomains.txt"));
    assert_eq!(ultimate, set("hagezi-ultimate.dnsmasq.txt"));
    assert_eq!(set("oisd-big.adblock.txt"), set("oisd-big.dnsmasq.txt"));

    // HaGeZi's "wildcard asterisk" file writes `*.x` for what its adblock file
    // writes as `||x^`. Read losslessly, `*.x` is subdomains only, so the same
    // names come out narrower, never wider.
    let pro = set("hagezi-pro.adblock.txt");
    let pro_wildcard = set("hagezi-pro.wildcard.txt");
    assert!(pro_wildcard.block.is_empty());
    assert_eq!(pro.block, pro_wildcard.block_subdomains);

    // Nothing in these lists is a line the grammar doesn't know.
    for (name, list) in &parsed {
        assert_eq!(list.report.rejected.get("unknown"), None, "{name}: {:?}", list.report.rejected_samples.get("unknown"));
    }

    // Everything at once: the union the benchmark uses.
    let all: Vec<_> = parsed.values().flat_map(|p| p.rules.iter()).collect();
    let union = DomainSet::from_rules(all.iter().copied());
    println!(
        "union of all {} lists: block {} subdomains-only {} allow {} covered {} duplicates {}",
        LISTS.len(),
        union.block.len(),
        union.block_subdomains.len(),
        union.allow.len(),
        union.covered,
        union.duplicates
    );
    json.insert(
        "union".into(),
        serde_json::json!({"block": union.block.len(), "block_subdomains": union.block_subdomains.len(), "covered": union.covered, "duplicates": union.duplicates}),
    );
    std::fs::write(cache().join("real-lists-report.json"), serde_json::to_string_pretty(&json).unwrap()).unwrap();
}
