//! One DNS question, start to finish, for every platform: the Mac's DNS
//! proxy, the Linux and Windows daemon and Android's local VPN all ask the
//! same `Filter` and only do the networking themselves.
//!
//! 1. `plan`: answer now (a rewrite, the self-test, a bypass check, a mode,
//!    a block) or forward the question upstream, with the verdict.
//! 2. `review`: once a forwarded question is answered, block it after all
//!    if its CNAME points at a blocked name or it rebinds, and shorten the
//!    TTL of a pass that can end.
//!
//! The decisions are `policy::guard_decide`, `policy::decide` and
//! `policy::after_answer`, proven in `proofs/`.

use crate::dns;
use crate::domain::suffixes;
use crate::guard::{bypass, rebinds, schedule_active, Bypass};
use crate::policy::{self, After, AnswerSignals, Guard, GuardSignals, ModeState, Signals, Verdict};
use crate::settings::{Mode, Settings};
use crate::snapshot::Matcher;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

/// The name only wDNS answers, and its answer while filtering: the apps'
/// "Am I protected?" check.
pub const SELF_TEST_NAME: &str = "check.wdns.app";
pub const SELF_TEST_ADDRESS: [u8; 4] = [192, 0, 2, 53];

/// Now, as Unix seconds and as the local weekday (0 Sunday) and minute of
/// the day, which schedules use. The caller knows the time zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    pub now: u64,
    pub weekday: u8,
    pub minute: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Plan {
    /// Answer with `response`.
    Answer { response: Vec<u8>, verdict: Verdict, reason: Option<String>, log: bool },
    /// Ask the upstream resolver, then `review` its answer.
    Forward { verdict: Verdict, log: bool },
}

/// Whether a mode is on at `clock`.
pub fn mode_on(mode: &Mode, clock: Clock) -> bool {
    let scheduled = mode.schedule.is_some_and(|s| schedule_active(s.days, s.start, s.end, clock.weekday, clock.minute));
    ModeState { on_until: mode.on_until, focus: mode.focus, off_until: mode.off_until }.is_on(clock.now, scheduled)
}

/// `name` or a parent of it is in `domains`.
fn covers_set(domains: &HashSet<String>, name: &str) -> bool {
    !domains.is_empty() && suffixes(name).any(|s| domains.contains(s))
}

struct Prepared {
    settings: Arc<Settings>,
    resolver_host: Option<String>,
    allowed: HashSet<String>,
    mode_domains: Vec<HashSet<String>>,
    rewrites: HashMap<String, (Option<[u8; 4]>, Option<[u8; 16]>)>,
}

impl Prepared {
    fn new(settings: Settings) -> Prepared {
        let mut rewrites: HashMap<String, (Option<[u8; 4]>, Option<[u8; 16]>)> = HashMap::new();
        for r in &settings.rewrites {
            let entry = rewrites.entry(r.name.clone()).or_default();
            match r.address.parse::<IpAddr>() {
                Ok(IpAddr::V4(a)) if entry.0.is_none() => entry.0 = Some(a.octets()),
                Ok(IpAddr::V6(a)) if entry.1.is_none() => entry.1 = Some(a.octets()),
                _ => {}
            }
        }
        rewrites.retain(|_, (v4, v6)| v4.is_some() || v6.is_some());
        let allowed: HashSet<String> = settings.allowed.iter().cloned().collect();
        let mode_domains: Vec<HashSet<String>> =
            settings.modes.iter().map(|m| m.domains.iter().cloned().collect()).collect();
        let resolver_host = settings.resolver.host();
        Prepared { settings: Arc::new(settings), resolver_host, allowed, mode_domains, rewrites }
    }

    fn paused(&self, clock: Clock) -> bool {
        self.settings.off_on_network.is_some() || clock.now < self.settings.paused_until
    }

    fn filtering(&self, clock: Clock) -> bool {
        self.settings.enabled && !self.paused(clock)
    }

    fn temp_allow(&self, name: &str, clock: Clock) -> bool {
        suffixes(name).any(|s| self.settings.allowed_until.get(s).is_some_and(|&until| until > clock.now))
    }

    fn mode_blocking(&self, name: &str, clock: Clock) -> Option<&Mode> {
        self.settings
            .modes
            .iter()
            .zip(self.mode_domains.iter())
            .find(|(m, set)| covers_set(set, name) && mode_on(m, clock))
            .map(|(m, _)| m)
    }
}

pub struct Filter {
    pub matcher: Matcher,
    prepared: RwLock<Arc<Prepared>>,
}

impl Default for Filter {
    fn default() -> Filter {
        Filter { matcher: Matcher::new(), prepared: RwLock::new(Arc::new(Prepared::new(Settings::default()))) }
    }
}

impl Filter {
    pub fn new() -> Filter {
        Filter::default()
    }

    pub fn set_settings(&self, settings: Settings) {
        *self.prepared.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(Prepared::new(settings));
    }

    pub fn settings(&self) -> Settings {
        (*self.current().settings).clone()
    }

    pub fn settings_arc(&self) -> Arc<Settings> {
        self.current().settings.clone()
    }

    fn current(&self) -> Arc<Prepared> {
        self.prepared.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Paused by hand, or off on this network.
    pub fn paused(&self, clock: Clock) -> bool {
        self.current().paused(clock)
    }

    fn lists(&self, p: &Prepared, name: &str, app: &str, clock: Clock) -> Verdict {
        let (enabled, paused) = (p.settings.enabled, p.paused(clock));
        match self.matcher.current() {
            Some(snapshot) => snapshot.lookup(name, app, enabled, paused),
            None => policy::decide(Signals { enabled, paused, ..Default::default() }),
        }
    }

    /// What happens before the lists, for a DNS question (`dns`) or a
    /// connection's server name, where bypass checks don't apply.
    fn guard(&self, p: &Prepared, name: &str, clock: Clock, dns: bool) -> (Guard, Option<String>) {
        let kind = if dns { bypass(name) } else { None };
        let mode = p.mode_blocking(name, clock);
        let keep_relay = p.settings.url_path_filtering && !p.settings.local_only;
        let g = policy::guard_decide(GuardSignals {
            filtering: p.filtering(clock),
            stop_bypasses: p.settings.stop_bypasses,
            bypass_firefox: kind == Some(Bypass::Firefox),
            bypass_relay: kind == Some(Bypass::PrivateRelay),
            bypass_doh: kind == Some(Bypass::EncryptedDns),
            resolver_host: p.resolver_host.as_deref() == Some(name),
            temp_allow: p.temp_allow(name, clock),
            user_allow: covers_set(&p.allowed, name),
            mode_block: mode.is_some(),
            keep_relay,
        });
        let reason = match g {
            Guard::Firefox => Some("bypass:firefox".to_string()),
            Guard::Relay => Some("bypass:relay".to_string()),
            Guard::EncryptedDns => Some("bypass:doh".to_string()),
            Guard::Mode => mode.map(|m| format!("mode:{}", m.name)),
            Guard::Lists | Guard::AllowedForNow => None,
        };
        (g, reason)
    }

    /// The verdict for a name a connection is opened to (the TLS server
    /// name), and why when a mode decided it.
    pub fn check(&self, name: &str, app: &str, clock: Clock) -> (Verdict, Option<String>) {
        let p = self.current();
        match self.guard(&p, name, clock, false) {
            (Guard::Mode, reason) => (Verdict::BlockUser, reason),
            (Guard::AllowedForNow, _) => (Verdict::PassUserAllow, None),
            _ => (self.lists(&p, name, app, clock), None),
        }
    }

    /// What to do with the question `query` for `name` from `app` ("" when
    /// unknown).
    pub fn plan(&self, query: &[u8], name: &str, app: &str, clock: Clock) -> Plan {
        let p = self.current();
        let answer = |response: Result<Vec<u8>, dns::DnsError>, verdict, reason: Option<String>| Plan::Answer {
            response: response.unwrap_or_default(),
            log: verdict != Verdict::PassDefault || p.settings.log_lookups,
            verdict,
            reason,
        };
        if p.settings.enabled {
            if let Some((v4, v6)) = p.rewrites.get(name) {
                return Plan::Answer {
                    response: dns::address_response(query, dns::REWRITE_TTL, *v4, *v6).unwrap_or_default(),
                    verdict: Verdict::PassDefault,
                    reason: None,
                    log: false,
                };
            }
        }
        if name == SELF_TEST_NAME {
            let response = if p.filtering(clock) {
                dns::address_response(query, dns::REWRITE_TTL, Some(SELF_TEST_ADDRESS), None)
            } else {
                dns::nxdomain_response(query)
            };
            return Plan::Answer { response: response.unwrap_or_default(), verdict: Verdict::PassDefault, reason: None, log: false };
        }
        let verdict = match self.guard(&p, name, clock, true) {
            (Guard::Firefox | Guard::Relay, reason) => return answer(dns::nxdomain_response(query), Verdict::BlockList, reason),
            (Guard::EncryptedDns, reason) => {
                return answer(dns::blocked_response(query, dns::BLOCKED_TTL), Verdict::BlockList, reason)
            }
            (Guard::Mode, reason) => return answer(dns::blocked_response(query, dns::BLOCKED_TTL), Verdict::BlockUser, reason),
            (Guard::AllowedForNow, _) => Verdict::PassUserAllow,
            (Guard::Lists, _) => {
                let v = self.lists(&p, name, app, clock);
                // Keep Apple's OHTTP relay reachable even if a third-party blocklist
                // lists mask.icloud.com while macOS URL path filtering needs it.
                if v == Verdict::BlockList
                    && p.settings.url_path_filtering
                    && !p.settings.local_only
                    && bypass(name) == Some(Bypass::PrivateRelay)
                {
                    Verdict::PassException
                } else {
                    v
                }
            }
        };
        if verdict.is_block() {
            return answer(dns::blocked_response(query, dns::BLOCKED_TTL), verdict, None);
        }
        Plan::Forward { verdict, log: p.settings.log_lookups }
    }

    /// The upstream's `response` to a forwarded question, possibly blocked
    /// after all, and the reason when it is. `split`: the network's own
    /// resolver answered.
    pub fn review(
        &self,
        query: &[u8],
        name: &str,
        app: &str,
        verdict: Verdict,
        response: Vec<u8>,
        split: bool,
        clock: Clock,
    ) -> (Vec<u8>, Option<String>) {
        let p = self.current();
        if verdict == Verdict::PassDefault && p.filtering(clock) {
            if let Ok(found) = dns::answers(&response) {
                let blocked_target = || {
                    found.cnames.iter().find(|c| {
                        self.matcher.current().is_some_and(|s| s.lookup(c, app, true, false).is_block())
                    })
                };
                let target = if p.settings.uncloak_cnames { blocked_target() } else { None };
                let after = policy::after_answer(AnswerSignals {
                    pass_default: true,
                    temp_allow: p.temp_allow(name, clock),
                    uncloak: p.settings.uncloak_cnames,
                    cname_blocked: target.is_some(),
                    block_rebinding: p.settings.block_rebinding,
                    split,
                    rebinds: rebinds(name, &found.addresses),
                });
                let reason = match after {
                    After::Cname => target.map(|t| format!("cname:{t}")),
                    After::Rebinding => Some("rebinding".to_string()),
                    After::Keep => None,
                };
                if let Some(reason) = reason {
                    if let Ok(blocked) = dns::blocked_response(query, dns::BLOCKED_TTL) {
                        return (blocked, Some(reason));
                    }
                }
            }
        }
        let mut response = response;
        if policy::verdict_short_ttl(verdict) {
            let _ = dns::cap_ttl(&mut response, dns::BLOCKED_TTL);
        }
        (response, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{Rewrite, Schedule};

    const MONDAY_NOON: Clock = Clock { now: 1_000_000, weekday: 1, minute: 12 * 60 };

    fn filter(settings: Settings) -> Filter {
        let f = Filter::new();
        f.set_settings(settings);
        f
    }

    fn on() -> Settings {
        Settings { enabled: true, ..Default::default() }
    }

    fn reason(plan: Plan) -> Option<String> {
        match plan {
            Plan::Answer { reason, .. } => reason,
            Plan::Forward { .. } => None,
        }
    }

    fn plan(f: &Filter, name: &str) -> Plan {
        f.plan(&dns::query(1, name, dns::TYPE_A), name, "", MONDAY_NOON)
    }

    #[test]
    fn bypass_checks_are_answered_unless_allowed() {
        let f = filter(on());
        assert_eq!(reason(plan(&f, "use-application-dns.net")).as_deref(), Some("bypass:firefox"));
        assert_eq!(reason(plan(&f, "mask.icloud.com")).as_deref(), Some("bypass:relay"));
        assert_eq!(reason(plan(&f, "dns.google")).as_deref(), Some("bypass:doh"));
        let f = filter(Settings { allowed: vec!["dns.google".into()], ..on() });
        assert!(matches!(plan(&f, "dns.google"), Plan::Forward { .. }));
        let f = filter(Settings {
            resolver: crate::settings::Resolver::Custom { url: "https://dns.google/dns-query".into() },
            ..on()
        });
        assert!(matches!(plan(&f, "dns.google"), Plan::Forward { .. }));
    }

    #[test]
    fn url_path_filtering_keeps_apple_relay_reachable() {
        // When URL path filtering is on (and local_only is off), mask.icloud.com
        // must not be blocked as a Private Relay bypass or by a third-party list,
        // while Firefox/DoH bypasses still block and local_only restores relay blocking.
        let dir = tempfile::tempdir().unwrap();
        let snap_path = dir.path().join("snap.wdns");
        crate::build::build(&crate::build::BuildRequest {
            generation: 1,
            lists: vec![crate::build::ListInput {
                id: "t".into(),
                path: None,
                text: Some("mask.icloud.com\nmask-h2.icloud.com\nads.example.com\n".into()),
            }],
            output: snap_path.to_str().unwrap().into(),
            ..Default::default()
        })
        .unwrap();

        let f = filter(Settings { url_path_filtering: true, local_only: false, ..on() });
        assert!(matches!(f.matcher.swap_to_path(&snap_path), crate::snapshot::SwapOutcome::Swapped { .. }));
        assert!(matches!(plan(&f, "mask.icloud.com"), Plan::Forward { verdict: Verdict::PassException, .. }));
        assert!(matches!(plan(&f, "mask-h2.icloud.com"), Plan::Forward { verdict: Verdict::PassException, .. }));
        assert_eq!(reason(plan(&f, "use-application-dns.net")).as_deref(), Some("bypass:firefox"));
        assert_eq!(reason(plan(&f, "dns.google")).as_deref(), Some("bypass:doh"));
        assert!(matches!(plan(&f, "ads.example.com"), Plan::Answer { verdict: Verdict::BlockList, .. }));

        // Turning on local_only kill switch restores full Private Relay bypass blocking.
        f.set_settings(Settings { url_path_filtering: true, local_only: true, ..on() });
        assert_eq!(reason(plan(&f, "mask.icloud.com")).as_deref(), Some("bypass:relay"));
    }

    #[test]
    fn modes_block_on_schedule_and_beat_allows() {
        let work = Mode {
            name: "Work".into(),
            domains: vec!["x.com".into()],
            schedule: Some(Schedule::default()),
            ..Default::default()
        };
        let mut s = Settings { modes: vec![work], allowed: vec!["x.com".into()], ..on() };
        s.allowed_until.insert("x.com".into(), MONDAY_NOON.now + 60);
        let f = filter(s.clone());
        assert_eq!(reason(plan(&f, "www.x.com")).as_deref(), Some("mode:Work"));
        assert_eq!(f.check("x.com", "", MONDAY_NOON).0, Verdict::BlockUser);
        // Saturday: the schedule is off, and the allow for a while applies.
        let saturday = Clock { weekday: 6, ..MONDAY_NOON };
        assert!(matches!(f.plan(&dns::query(1, "x.com", 1), "x.com", "", saturday), Plan::Forward { verdict: Verdict::PassUserAllow, .. }));
        // Turned off by hand until the window ends.
        s.modes[0].off_until = MONDAY_NOON.now + 3600;
        assert!(matches!(plan(&filter(s), "x.com"), Plan::Forward { .. }));
    }

    #[test]
    fn rewrites_and_the_self_test() {
        let f = filter(Settings {
            rewrites: vec![Rewrite { name: "nas.home".into(), address: "192.168.1.5".into() }],
            paused_until: MONDAY_NOON.now + 60,
            ..on()
        });
        let Plan::Answer { response, .. } = plan(&f, "nas.home") else { panic!() };
        assert_eq!(dns::answers(&response).unwrap().addresses, vec!["192.168.1.5".parse::<IpAddr>().unwrap()]);
        // Paused: the self-test says "not protected".
        let Plan::Answer { response, .. } = plan(&f, SELF_TEST_NAME) else { panic!() };
        assert!(dns::answers(&response).unwrap().addresses.is_empty());
        let Plan::Answer { response, .. } = plan(&filter(on()), SELF_TEST_NAME) else { panic!() };
        assert_eq!(dns::answers(&response).unwrap().addresses, vec![IpAddr::from(SELF_TEST_ADDRESS)]);
    }

    #[test]
    fn rebinding_is_blocked_after_the_answer_except_from_the_networks_resolver() {
        let f = filter(on());
        let query = dns::query(1, "evil.example.com", dns::TYPE_A);
        let local = dns::address_response(&query, 60, Some([192, 168, 1, 1]), None).unwrap();
        let (_, reason) = f.review(&query, "evil.example.com", "", Verdict::PassDefault, local.clone(), false, MONDAY_NOON);
        assert_eq!(reason.as_deref(), Some("rebinding"));
        let (_, reason) = f.review(&query, "evil.example.com", "", Verdict::PassDefault, local.clone(), true, MONDAY_NOON);
        assert_eq!(reason, None);
        let (_, reason) = f.review(&query, "evil.example.com", "", Verdict::PassUserAllow, local, false, MONDAY_NOON);
        assert_eq!(reason, None);
    }

    #[test]
    fn a_name_whose_cname_points_at_a_blocked_tracker_is_blocked() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("snapshot");
        let request = crate::build::BuildRequest {
            generation: 1,
            lists: vec![crate::build::ListInput { id: "l".into(), path: None, text: Some("tracker.net\n".into()) }],
            output: out.to_str().unwrap().into(),
            ..Default::default()
        };
        crate::build::build(&request).unwrap();
        let f = filter(on());
        assert!(matches!(f.matcher.swap_to_path(&out), crate::snapshot::SwapOutcome::Swapped { .. }));
        let name = "metrics.shop.example";
        let query = dns::query(7, name, dns::TYPE_A);
        let cloaked = dns::tests::cname_response(name, "shop.tracker.net", [93, 184, 216, 34]);
        let (response, reason) = f.review(&query, name, "", Verdict::PassDefault, cloaked.clone(), false, MONDAY_NOON);
        assert_eq!(reason.as_deref(), Some("cname:shop.tracker.net"));
        assert_eq!(dns::answers(&response).unwrap().addresses, vec!["0.0.0.0".parse::<IpAddr>().unwrap()]);
        // Off when the user turns uncloaking off, and for a name allowed for a while.
        f.set_settings(Settings { uncloak_cnames: false, ..on() });
        assert_eq!(f.review(&query, name, "", Verdict::PassDefault, cloaked.clone(), false, MONDAY_NOON).1, None);
        let mut s = on();
        s.allowed_until.insert("shop.example".into(), MONDAY_NOON.now + 1);
        f.set_settings(s);
        assert_eq!(f.review(&query, name, "", Verdict::PassDefault, cloaked, false, MONDAY_NOON).1, None);
    }
}
