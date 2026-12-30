//! Evaluate per-profile rules before resolution and review upstream answers.

use super::{action, unix_secs, Engine, Judged, Local};
use crate::store::HotProfile;
use serde::Serialize;
use std::collections::HashSet;
use std::net::IpAddr;
use wdns_core::dns;
use wdns_core::domain::{normalize, suffixes};
use wdns_core::filter::{SELF_TEST_ADDRESS, SELF_TEST_NAME};
use wdns_core::guard::{bypass, rebinds, Bypass};
use wdns_core::multi::MultiIndex;
use wdns_core::policy::{self, After, AnswerSignals, Guard, GuardSignals, Signals, Verdict};

#[derive(Clone, Debug, Serialize)]
pub struct ExplainResult {
    pub domain: String,
    pub action: String,
    pub reason: String,
    pub lists: Vec<String>,
}

impl Engine {
    /// The verdict for a name under the profile's current rules. A forwarded
    /// name is reported as allowed: the upstream answer is not reviewed here.
    pub fn explain(&self, profile_id: &str, raw_domain: &str) -> Result<ExplainResult, String> {
        let hot = self.store.get_hot(profile_id).ok_or("profile not found")?;
        let domain = normalize(raw_domain).map_err(|e| format!("{raw_domain}: {e:?}"))?;
        let (blocked, reason, lists) = match self.judge(&hot, &self.index.load(), &domain, None, unix_secs(), true) {
            Judged::Local { kind, reason, lists } => (kind.blocks(), reason.to_owned(), lists),
            Judged::Forward(verdict) => (false, pass_reason(verdict).to_owned(), Vec::new()),
        };
        Ok(ExplainResult { domain, action: action(blocked).to_owned(), reason, lists })
    }

    /// The rules for `name` before any upstream answer. `qtype` picks which
    /// rewrite applies; `None` (explain) accepts any.
    pub(super) fn judge(
        &self,
        hot: &HotProfile,
        index: &MultiIndex,
        name: &str,
        qtype: Option<u16>,
        now: u64,
        collect_lists: bool,
    ) -> Judged {
        let c = &hot.config;
        let paused = c.paused_until > now;
        let filtering = c.enabled && !paused;
        if filtering && name == SELF_TEST_NAME {
            let kind = Local::Address(IpAddr::from(SELF_TEST_ADDRESS));
            return Judged::Local { kind, reason: "self-test", lists: Vec::new() };
        }
        if filtering {
            if let Some(ip) = rewrite_for(hot, name, qtype) {
                return Judged::Local { kind: Local::Address(ip), reason: "rewrite", lists: Vec::new() };
            }
        }

        let kind = bypass(name);
        let guard = policy::guard_decide(GuardSignals {
            filtering,
            stop_bypasses: c.stop_bypasses,
            bypass_firefox: kind == Some(Bypass::Firefox),
            bypass_relay: kind == Some(Bypass::PrivateRelay),
            bypass_doh: kind == Some(Bypass::EncryptedDns),
            resolver_host: false,
            temp_allow: false,
            user_allow: covers_set(&hot.allowed, name),
            mode_block: false,
            // Keep Apple's privacy relay reachable when keep_apple_relay is on
            // (the default) so a wDNS Everywhere router doesn't break the wDNS iOS app.
            keep_relay: c.keep_apple_relay,
        });
        match guard {
            Guard::Firefox => {
                return Judged::Local { kind: Local::NxDomain, reason: "bypass-firefox", lists: Vec::new() }
            }
            Guard::Relay => return Judged::Local { kind: Local::NxDomain, reason: "bypass-relay", lists: Vec::new() },
            Guard::EncryptedDns => {
                return Judged::Local { kind: Local::Blocked, reason: "bypass-doh", lists: Vec::new() }
            }
            Guard::Lists | Guard::Mode | Guard::AllowedForNow => {}
        }

        match self.name_verdict(hot, index, name, paused, collect_lists) {
            (Verdict::BlockUser, _) => Judged::Local { kind: Local::Blocked, reason: "user-block", lists: Vec::new() },
            (Verdict::BlockList | Verdict::PassDefault, _)
                if c.keep_apple_relay && kind == Some(Bypass::PrivateRelay) =>
            {
                // Keep Apple's privacy relay reachable even when a selected list
                // (e.g. hagezi-doh-bypass) blocks mask.icloud.com or its CNAME target.
                Judged::Forward(Verdict::PassException)
            }
            (Verdict::BlockList, lists) => Judged::Local { kind: Local::Blocked, reason: "list", lists },
            (verdict, _) => Judged::Forward(verdict),
        }
    }

    /// The user's rules and the selected lists for `name`, with the ids of the
    /// lists that block it when `collect_lists` is true.
    fn name_verdict(
        &self,
        hot: &HotProfile,
        index: &MultiIndex,
        name: &str,
        paused: bool,
        collect_lists: bool,
    ) -> (Verdict, Vec<String>) {
        let c = &hot.config;
        // Fast path: disabled or paused profiles skip shared and custom list scans completely.
        if !c.enabled {
            return (Verdict::PassDisabled, Vec::new());
        }
        if paused {
            return (Verdict::PassPaused, Vec::new());
        }
        let masks = index.lookup_masks(name, hot.list_mask(index));
        let mut list_allow = masks.allow != 0;
        let mut list_block = masks.block != 0;
        let mut custom_hits: Vec<String> = Vec::new();
        if !c.custom_lists.is_empty() {
            for cl in &c.custom_lists {
                if let Some(custom_idx) = self.custom_lists.get_index(&cl.id) {
                    let cm = custom_idx.lookup_masks(name, 1);
                    if cm.allow != 0 {
                        list_allow = true;
                    }
                    if cm.block != 0 {
                        list_block = true;
                        if collect_lists {
                            custom_hits.push(cl.id.clone());
                        }
                    }
                }
            }
        }
        let verdict = policy::decide(Signals {
            enabled: c.enabled,
            paused,
            user_allow: covers_set(&hot.allowed, name),
            user_block: covers_set(&hot.blocked, name),
            exception: c.exceptions_enabled && suffixes(name).any(|s| self.exceptions.contains(s)),
            list_allow,
            list_block,
            ..Default::default()
        });
        let lists = if collect_lists && verdict == Verdict::BlockList {
            let mut ids: Vec<String> = index.list_ids_for_mask(masks.block).into_iter().map(str::to_owned).collect();
            ids.extend(custom_hits);
            ids
        } else {
            Vec::new()
        };
        (verdict, lists)
    }

    /// After an upstream answer to a passing name: the reason to block it
    /// after all, if a CNAME points at a blocked name or the name rebinds.
    pub(super) fn review(
        &self,
        hot: &HotProfile,
        index: &MultiIndex,
        name: &str,
        verdict: Verdict,
        answer: &[u8],
        collect_lists: bool,
    ) -> Option<(&'static str, Vec<String>)> {
        let c = &hot.config;
        if verdict != Verdict::PassDefault || !(c.uncloak_cnames || c.block_rebinding) {
            return None;
        }
        let found = dns::answers(answer).ok()?;
        let cloaked = if c.uncloak_cnames {
            found.cnames.iter().find_map(|target| {
                let (verdict, lists) = self.name_verdict(hot, index, target, false, collect_lists);
                verdict.is_block().then_some(lists)
            })
        } else {
            None
        };
        match policy::after_answer(AnswerSignals {
            pass_default: true,
            temp_allow: false,
            uncloak: c.uncloak_cnames,
            cname_blocked: cloaked.is_some(),
            block_rebinding: c.block_rebinding,
            split: false,
            rebinds: c.block_rebinding && rebinds(name, &found.addresses),
        }) {
            After::Cname => Some(("cname", cloaked.unwrap_or_default())),
            After::Rebinding => Some(("rebinding", Vec::new())),
            After::Keep => None,
        }
    }
}

/// `name` or a parent of it is in `domains`.
fn covers_set(domains: &HashSet<String>, name: &str) -> bool {
    !domains.is_empty() && suffixes(name).any(|s| domains.contains(s))
}

/// The first rewrite for `name` whose address fits `qtype`.
fn rewrite_for(hot: &HotProfile, name: &str, qtype: Option<u16>) -> Option<IpAddr> {
    let (v4, v6) = hot.rewrites.get(name)?;
    match qtype {
        Some(dns::TYPE_A) => *v4,
        Some(dns::TYPE_AAAA) => *v6,
        None => v4.or(*v6),
        _ => None,
    }
}

pub(super) fn pass_reason(v: Verdict) -> &'static str {
    match v {
        Verdict::PassDisabled => "disabled",
        Verdict::PassPaused => "paused",
        Verdict::PassUserAllow => "user-allow",
        Verdict::PassException => "exception",
        Verdict::PassListAllow => "list-allow",
        _ => "default",
    }
}
