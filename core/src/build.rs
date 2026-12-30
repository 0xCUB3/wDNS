//! Lists and user rules in, snapshot out. The app calls this through
//! `wdns_build` and then tells the extension to swap.

use crate::domain;
use crate::grammar::Report;
use crate::set::DomainSetBuilder;
use crate::snapshot::{self, AppRules, Rules};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BuildRequest {
    /// Must be larger than the snapshot the extension holds, or it won't swap.
    pub generation: u64,
    pub lists: Vec<ListInput>,
    #[serde(default)]
    pub user_block: Vec<String>,
    #[serde(default)]
    pub user_allow: Vec<String>,
    /// Apple compatibility exceptions the user hasn't turned off.
    #[serde(default)]
    pub exceptions: Vec<String>,
    #[serde(default)]
    pub apps: Vec<AppInput>,
    /// Where to write the snapshot. Written atomically.
    pub output: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListInput {
    pub id: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AppInput {
    pub app: String,
    #[serde(default)]
    pub always_allow: bool,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub block: Vec<String>,
}

#[derive(Serialize, Debug)]
pub struct ListReport {
    pub id: String,
    pub domains: u64,
    pub report: Report,
}

#[derive(Serialize, Debug)]
pub struct BuildReport {
    pub generation: u64,
    pub lists: Vec<ListReport>,
    pub block: usize,
    pub block_subdomains: usize,
    pub allow: usize,
    pub covered: u64,
    pub duplicates: u64,
    /// User and per-app rules that aren't valid domains, with the reason.
    pub invalid_rules: Vec<String>,
    pub bytes: usize,
    pub millis: u128,
}

pub fn read_list(list: &ListInput) -> Result<String, String> {
    match (&list.path, &list.text) {
        (Some(_), Some(_)) => Err(format!("list {} has both path and text", list.id)),
        (Some(path), None) => {
            let bytes = std::fs::read(path).map_err(|e| format!("cannot read list {}: {e}", list.id))?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }
        (None, Some(text)) => Ok(text.clone()),
        (None, None) => Err(format!("list {} has neither path nor text", list.id)),
    }
}

fn normalize_all(names: &[String], what: &str, invalid: &mut Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = names
        .iter()
        .filter_map(|n| match domain::normalize(n.trim()) {
            Ok(d) => Some(d),
            Err(e) => {
                invalid.push(format!("{what} {n:?}: {e:?}"));
                None
            }
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn build(request: &BuildRequest) -> Result<BuildReport, String> {
    let started = Instant::now();
    let mut builder = DomainSetBuilder::new();
    let mut lists = Vec::with_capacity(request.lists.len());
    for list in &request.lists {
        let text = read_list(list)?;
        let report = builder.add_list(&text);
        lists.push(ListReport {
            id: list.id.clone(),
            domains: report.accepted_total(),
            report,
        });
    }
    let set = builder.finish();

    let mut invalid = Vec::new();
    let user_rules = Rules {
        user_block: normalize_all(&request.user_block, "blocked", &mut invalid),
        user_allow: normalize_all(&request.user_allow, "allowed", &mut invalid),
        exceptions: normalize_all(&request.exceptions, "exception", &mut invalid),
        apps: request
            .apps
            .iter()
            .map(|a| AppRules {
                app: a.app.clone(),
                always_allow: a.always_allow,
                allow: normalize_all(&a.allow, &format!("{} allowed", a.app), &mut invalid),
                block: normalize_all(&a.block, &format!("{} blocked", a.app), &mut invalid),
            })
            .collect(),
    };
    let created = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let bytes = snapshot::encode(&set, &user_rules, request.generation, created);
    snapshot::write_atomically(Path::new(&request.output), &bytes)
        .map_err(|e| format!("cannot write snapshot: {e}"))?;
    Ok(BuildReport {
        generation: request.generation,
        lists,
        block: set.block.len(),
        block_subdomains: set.block_subdomains.len(),
        allow: set.allow.len(),
        covered: set.covered,
        duplicates: set.duplicates,
        invalid_rules: invalid,
        bytes: bytes.len(),
        millis: started.elapsed().as_millis(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Verdict;
    use crate::snapshot::Snapshot;

    #[test]
    fn builds_a_snapshot_the_matcher_reads() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("s.bin");
        let report = build(&BuildRequest {
            generation: 4,
            lists: vec![
                ListInput { id: "a".into(), path: None, text: Some("0.0.0.0 ads.example.com\n||a.com/x\n".into()) },
                ListInput { id: "b".into(), path: None, text: Some("example.com\n".into()) },
            ],
            user_allow: vec!["CDN.Example.com.".into(), "bad name".into()],
            apps: vec![AppInput { app: "com.x".into(), always_allow: true, ..Default::default() }],
            output: output.to_string_lossy().into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(report.block, 1);
        assert_eq!(report.covered, 1);
        assert_eq!(report.lists[0].report.rejected["path"], 1);
        assert_eq!(report.invalid_rules.len(), 1);
        let snap = Snapshot::open(&output).unwrap();
        assert_eq!(snap.generation, 4);
        assert_eq!(snap.lookup("x.example.com", "", true, false), Verdict::BlockList);
        assert_eq!(snap.lookup("cdn.example.com", "", true, false), Verdict::PassUserAllow);
        assert_eq!(snap.lookup("x.example.com", "com.x", true, false), Verdict::PassAppAlwaysAllow);
    }
}
