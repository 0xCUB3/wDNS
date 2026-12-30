//! The rules whose laws are proven with gdp-wired (`core/proofs`).
//!
//! Each function here is the shipped implementation. `proofs/` states the
//! rules read from this file by gdp-wired's Rust extractor, which checks each
//! rule by compiling and running this code beside it, then proves the laws.
//! The rules are read again on every run, so a change here is proven or
//! refuted as it is. Keep these to the extractor's subset: plain fields,
//! `new` constructors and `&mut self` methods.

/// What the matcher found for one query. Every field is a fact about the
/// query, the requesting app or the user's state; `decide` turns them into a
/// verdict.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Signals {
    pub enabled: bool,
    pub paused: bool,
    /// The requesting app is set to "Always allow".
    pub app_always_allow: bool,
    /// A per-app allow rule for this app covers the name.
    pub app_allow: bool,
    /// A per-app block rule for this app covers the name.
    pub app_block: bool,
    pub user_allow: bool,
    pub user_block: bool,
    /// An Apple compatibility exception the user hasn't turned off.
    pub exception: bool,
    pub list_allow: bool,
    pub list_block: bool,
}

impl Signals {
    pub const BITS: [&'static str; 10] = [
        "enabled",
        "paused",
        "app_always_allow",
        "app_allow",
        "app_block",
        "user_allow",
        "user_block",
        "exception",
        "list_allow",
        "list_block",
    ];

    pub fn from_bits(bits: u32) -> Signals {
        let b = |i: u32| bits & (1 << i) != 0;
        Signals {
            enabled: b(0),
            paused: b(1),
            app_always_allow: b(2),
            app_allow: b(3),
            app_block: b(4),
            user_allow: b(5),
            user_block: b(6),
            exception: b(7),
            list_allow: b(8),
            list_block: b(9),
        }
    }
}

/// A verdict and the rule that decided it. Codes are stable: the log stores them.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    PassDefault = 0,
    PassDisabled = 1,
    PassPaused = 2,
    PassAppAlwaysAllow = 3,
    PassAppAllow = 4,
    PassUserAllow = 5,
    PassException = 6,
    PassListAllow = 7,
    BlockApp = 16,
    BlockUser = 17,
    BlockList = 18,
}

impl Verdict {
    pub fn is_block(self) -> bool {
        (self as u32) >= 16
    }

    pub fn from_code(code: u32) -> Option<Verdict> {
        [
            Verdict::PassDefault, Verdict::PassDisabled, Verdict::PassPaused, Verdict::PassAppAlwaysAllow,
            Verdict::PassAppAllow, Verdict::PassUserAllow, Verdict::PassException, Verdict::PassListAllow,
            Verdict::BlockApp, Verdict::BlockUser, Verdict::BlockList,
        ]
        .into_iter()
        .find(|v| *v as u32 == code)
    }
}

/// A pass that is due to a pause, an allow or protection being off: its
/// answer gets the blocked answers' short TTL, because the reason can end
/// and mDNSResponder would keep serving the answer until its TTL runs out.
/// `decide` gives such a pass a verdict other than `PassDefault` (proven in
/// proofs/laws/decide.test.mjs).
pub fn verdict_short_ttl(v: Verdict) -> bool {
    v != Verdict::PassDefault && v != Verdict::BlockApp && v != Verdict::BlockUser && v != Verdict::BlockList
}

/// Precedence, most specific first: off or paused, then the app's own
/// settings, then the user's global rules, then compatibility exceptions,
/// then the lists. Within each level an allow beats a block.
pub fn decide(s: Signals) -> Verdict {
    if !s.enabled {
        Verdict::PassDisabled
    } else if s.paused {
        Verdict::PassPaused
    } else if s.app_always_allow {
        Verdict::PassAppAlwaysAllow
    } else if s.app_allow {
        Verdict::PassAppAllow
    } else if s.app_block {
        Verdict::BlockApp
    } else if s.user_allow {
        Verdict::PassUserAllow
    } else if s.user_block {
        Verdict::BlockUser
    } else if s.exception {
        Verdict::PassException
    } else if s.list_allow {
        Verdict::PassListAllow
    } else if s.list_block {
        Verdict::BlockList
    } else {
        Verdict::PassDefault
    }
}

// MARK: - Before the lists: bypasses, modes, allows for a while

/// Facts about a DNS question that are decided before the lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuardSignals {
    /// Protection is on and not paused.
    pub filtering: bool,
    /// The user wants bypass checks answered (stop_bypasses).
    pub stop_bypasses: bool,
    /// Firefox's check for whether to turn its own encrypted DNS off.
    pub bypass_firefox: bool,
    /// iCloud Private Relay's check for whether to turn itself off.
    pub bypass_relay: bool,
    /// A public encrypted DNS service.
    pub bypass_doh: bool,
    /// The host of the encrypted resolver the user chose.
    pub resolver_host: bool,
    /// The user allowed the name (or a parent) for a while.
    pub temp_allow: bool,
    /// The user allowed the name (or a parent) everywhere.
    pub user_allow: bool,
    /// A mode that's on blocks the name.
    pub mode_block: bool,
    /// Apple's OHTTP / Private Relay must stay reachable (URL path filtering is on).
    pub keep_relay: bool,
}

/// What happens before the lists. Codes are stable across the C ABI.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guard {
    /// The lists decide.
    Lists = 0,
    /// Answer "no such name", so Firefox keeps using the system's DNS.
    Firefox = 1,
    /// Answer "no such name", so Private Relay stays off on this network.
    Relay = 2,
    /// Answer blocked: an encrypted DNS service that would go around wDNS.
    EncryptedDns = 3,
    /// Answer blocked: a mode that's on.
    Mode = 4,
    /// Let it through: allowed for a while.
    AllowedForNow = 5,
}

/// Precedence: nothing while off or paused; then bypass checks, unless the
/// user allowed the name or it is their own resolver; then modes, which no
/// allow lifts; then allows for a while, which beat every list and rule.
pub fn guard_decide(g: GuardSignals) -> Guard {
    let allowed = g.temp_allow || g.user_allow || g.resolver_host;
    if !g.filtering {
        Guard::Lists
    } else if g.stop_bypasses && !allowed && g.bypass_firefox {
        Guard::Firefox
    } else if g.stop_bypasses && !allowed && g.bypass_relay && !g.keep_relay {
        Guard::Relay
    } else if g.stop_bypasses && !allowed && g.bypass_doh {
        Guard::EncryptedDns
    } else if g.mode_block {
        Guard::Mode
    } else if g.temp_allow {
        Guard::AllowedForNow
    } else {
        Guard::Lists
    }
}

// MARK: - After the answer: CNAME cloaking and DNS rebinding

/// Facts about an answer to a question that passed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AnswerSignals {
    /// The question passed only because nothing blocked it (`PassDefault`),
    /// not because of a pause, an allow or protection being off.
    pub pass_default: bool,
    pub temp_allow: bool,
    /// The user wants CNAME cloaking blocked.
    pub uncloak: bool,
    /// A CNAME in the answer points at a blocked name.
    pub cname_blocked: bool,
    /// The user wants DNS rebinding blocked.
    pub block_rebinding: bool,
    /// The network's own resolver answered (split DNS), where local
    /// addresses are expected.
    pub split: bool,
    /// A public name answered with a local address.
    pub rebinds: bool,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    Keep = 0,
    Cname = 1,
    Rebinding = 2,
}

/// Only a default pass is looked at again: an allow, a pause or an
/// exception meant to let the name through.
pub fn after_answer(a: AnswerSignals) -> After {
    if !a.pass_default || a.temp_allow {
        After::Keep
    } else if a.uncloak && a.cname_blocked {
        After::Cname
    } else if a.block_rebinding && !a.split && a.rebinds {
        After::Rebinding
    } else {
        After::Keep
    }
}

// MARK: - Schedules

/// Whether a weekly window covers `minute` of today. `today` and
/// `yesterday`: the window starts on those days. `start` and `end` are
/// minutes of the day; a window that ends at or before it starts runs past
/// midnight into the next day, and one that starts and ends at the same
/// minute covers the whole day.
pub fn window_covers(start: u16, end: u16, minute: u16, today: bool, yesterday: bool) -> bool {
    if start < end {
        today && start <= minute && minute < end
    } else if start == end {
        today
    } else {
        (today && minute >= start) || (yesterday && minute < end)
    }
}

// MARK: - Modes

/// "Until I turn it off": ten years.
pub const MODE_FOREVER_SECONDS: u64 = 10 * 365 * 86_400;

/// Whether a mode is on: by hand, by a Focus, or by its schedule unless it
/// was turned off by hand for the window. Times are Unix seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModeState {
    pub on_until: u64,
    pub focus: bool,
    pub off_until: u64,
}

impl ModeState {
    pub fn new() -> ModeState {
        ModeState { on_until: 0, focus: false, off_until: 0 }
    }

    /// `scheduled`: the mode's schedule covers now.
    pub fn is_on(&self, now: u64, scheduled: bool) -> bool {
        self.on_until > now || self.focus || (self.off_until <= now && scheduled)
    }

    /// On for `seconds` (at least one), or until turned off when 0.
    pub fn turn_on(&mut self, now: u64, seconds: u64) {
        let length = if seconds == 0 { 315_360_000 } else { seconds }; // MODE_FOREVER_SECONDS
        self.off_until = 0;
        self.on_until = now.saturating_add(length);
    }

    /// Off now. `window_end`: when the schedule window covering now ends (0
    /// when none does); the schedule stays off until then.
    pub fn turn_off(&mut self, now: u64, window_end: u64) {
        self.on_until = 0;
        self.focus = false;
        self.off_until = if window_end > now { window_end } else { 0 };
    }

    pub fn set_focus(&mut self, on: bool) {
        self.focus = on;
    }
}

// MARK: - Resolver and filter health (build plan §10.5)

/// What to do once the encrypted resolver is unavailable. The user picks it;
/// nothing else changes it.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback {
    /// Keep trying DoH and answer SERVFAIL when it fails.
    Refuse = 0,
    /// Send queries to the system's plaintext DNS while degraded.
    System = 1,
}

/// The upstream the user chose.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upstream {
    /// Cloudflare, Quad9 or a custom DoH URL.
    Encrypted = 0,
    /// The system's resolver, chosen on purpose.
    System = 1,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Doh = 0,
    Plaintext = 1,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthEvent {
    DohOk = 0,
    DohFail = 1,
    FilterLoaded = 2,
    FilterFailed = 3,
    /// The user chose a fallback policy (`arg` is a `Fallback`).
    SetFallback = 4,
    /// The user chose an upstream (`arg` is an `Upstream`).
    SetUpstream = 5,
}

impl HealthEvent {
    pub fn from_u32(v: u32) -> Option<HealthEvent> {
        use HealthEvent::*;
        Some(match v {
            0 => DohOk,
            1 => DohFail,
            2 => FilterLoaded,
            3 => FilterFailed,
            4 => SetFallback,
            5 => SetUpstream,
            _ => return None,
        })
    }
}

/// The filter and the resolver are tracked apart: a missing snapshot never
/// changes where queries go, and a failing resolver never turns the filter off.
/// Each method is one event; `route` is recomputed after every one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Health {
    /// Consecutive DoH failures that mark the resolver degraded (at least 1).
    pub threshold: u32,
    /// Consecutive DoH failures, capped at the threshold.
    pub failures: u32,
    pub degraded: bool,
    pub filter_available: bool,
    pub fallback: Fallback,
    pub upstream: Upstream,
    /// Where the next query goes.
    pub route: Route,
}

impl Health {
    /// Healthy, no snapshot loaded yet, encrypted upstream, refuse on failure.
    pub fn new(threshold: u32) -> Health {
        Health {
            threshold: threshold.max(1),
            failures: 0,
            degraded: false,
            filter_available: false,
            fallback: Fallback::Refuse,
            upstream: Upstream::Encrypted,
            route: Route::Doh,
        }
    }

    pub fn doh_ok(&mut self) {
        self.failures = 0;
        self.degraded = false;
        self.reroute();
    }

    pub fn doh_fail(&mut self) {
        self.degraded = self.failures + 1 >= self.threshold;
        self.failures = (self.failures + 1).min(self.threshold);
        self.reroute();
    }

    pub fn filter_loaded(&mut self) {
        self.filter_available = true;
        self.reroute();
    }

    pub fn filter_failed(&mut self) {
        self.filter_available = false;
        self.reroute();
    }

    /// Only the user calls this.
    pub fn set_fallback(&mut self, fallback: Fallback) {
        self.fallback = fallback;
        self.reroute();
    }

    /// A new upstream starts healthy.
    pub fn set_upstream(&mut self, upstream: Upstream) {
        self.upstream = upstream;
        self.failures = 0;
        self.degraded = false;
        self.reroute();
    }

    /// True when the encrypted upstream is degraded and a periodic recovery
    /// probe must run so plaintext fallback can never become permanent.
    pub fn needs_probe(&self) -> bool {
        self.upstream == Upstream::Encrypted && self.degraded
    }

    /// Plaintext only for the system upstream chosen on purpose, or while
    /// degraded under a fallback the user chose.
    fn reroute(&mut self) {
        self.route = if self.upstream == Upstream::System
            || (self.degraded && self.fallback == Fallback::System)
        {
            Route::Plaintext
        } else {
            Route::Doh
        };
    }

    /// Applies a `HealthEvent` code from the C ABI.
    pub fn apply(&mut self, event: HealthEvent, arg: u32) {
        match event {
            HealthEvent::DohOk => self.doh_ok(),
            HealthEvent::DohFail => self.doh_fail(),
            HealthEvent::FilterLoaded => self.filter_loaded(),
            HealthEvent::FilterFailed => self.filter_failed(),
            HealthEvent::SetFallback => {
                self.set_fallback(if arg == 1 { Fallback::System } else { Fallback::Refuse })
            }
            HealthEvent::SetUpstream => {
                self.set_upstream(if arg == 1 { Upstream::System } else { Upstream::Encrypted })
            }
        }
    }
}

// MARK: - Pause

/// The longest pause, "until tomorrow" included.
pub const MAX_PAUSE_SECONDS: u64 = 86_400;

/// When filtering resumes. Times are Unix seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pause {
    pub until: u64,
}

impl Pause {
    pub fn new() -> Pause {
        Pause { until: 0 }
    }

    /// Pauses for `seconds` from `now`, capped at a day.
    pub fn pause(&mut self, now: u64, seconds: u64) {
        self.until = now.saturating_add(seconds.min(MAX_PAUSE_SECONDS));
    }

    pub fn resume(&mut self) {
        self.until = 0;
    }

    pub fn is_paused(&self, now: u64) -> bool {
        now < self.until
    }
}

// MARK: - Snapshot swap

/// What the extension has loaded. A candidate snapshot replaces the active
/// one only when its format is the supported one, its checksum holds, and
/// its generation is newer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Swap {
    pub supported: u32,
    pub has_active: bool,
    pub generation: u64,
    pub format: u32,
    pub checksum_ok: bool,
}

impl Swap {
    pub fn new(supported: u32) -> Swap {
        Swap { supported, has_active: false, generation: 0, format: 0, checksum_ok: false }
    }

    pub fn accepts(&self, format: u32, generation: u64, checksum_ok: bool) -> bool {
        format == self.supported && checksum_ok && (!self.has_active || generation > self.generation)
    }

    /// Takes the candidate if it is accepted; returns whether it was.
    pub fn offer(&mut self, format: u32, generation: u64, checksum_ok: bool) -> bool {
        let accepted = self.accepts(format, generation, checksum_ok);
        if accepted {
            self.has_active = true;
            self.generation = generation;
            self.format = format;
            self.checksum_ok = checksum_ok;
        }
        accepted
    }
}

// MARK: - Bloom reseed loop

/// The verifier's tries. Succeeds only on a try with zero hits; gives up
/// after `max` tries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reseed {
    pub max: u32,
    pub tries: u32,
    pub done: bool,
    pub success: bool,
    pub last_hits: u64,
}

impl Reseed {
    pub fn new(max: u32) -> Reseed {
        Reseed { max: max.max(1), tries: 0, done: false, success: false, last_hits: 0 }
    }

    /// One try that found `hits` excluded keys in the filter.
    pub fn record(&mut self, hits: u64) {
        if self.done {
            return;
        }
        self.tries += 1;
        self.last_hits = hits;
        self.success = hits == 0;
        self.done = hits == 0 || self.tries >= self.max;
    }
}

// MARK: - Offline URL-path trie collapse gate

/// Evidence on one node of a per-host URL path trie during offline rule
/// compilation (`url_compile.rs`). `collapse_decide` determines whether the
/// node can be emitted as an unconditional `NEURLFilter` `host/path` key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CollapseSignals {
    /// Path depth is in `1..=MAX_URL_PATH_SEGMENTS` (never collapses to bare host).
    pub valid_depth: bool,
    /// Any static `@@` exception, compat exception, nav link or allowed child taints the node.
    pub tainted: bool,
    /// Terminal segment is a generic infrastructure/ambiguous path (/api, /v1, /track, ...).
    pub protected_segment: bool,
    /// Explicitly written as an unmodified static `||host/path` rule (Tier A).
    pub static_anchored: bool,
    /// Inductive fan-out and cross-page support met (>= 5 blocked children across >= 2 pages).
    pub inductive_fanout: bool,
    /// High-entropy dynamic children (>= 3 IDs/hashes) under an ad/telemetry segment.
    pub dynamic_ad_children: bool,
    /// Observed as a main document or large 2xx HTML response.
    pub main_doc_or_html: bool,
    /// Observed as an allowed request once query strings are stripped.
    pub allowed_ignoring_query: bool,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Collapse {
    Drop = 0,
    KeepTierA = 1,
    CollapseTierB = 2,
}

/// Decides whether a URL-path trie node is safe to emit.
/// Hard safety walls: valid depth, untainted, never a main document/HTML,
/// never allowed when queries are stripped. Tier B inductive collapse also
/// refuses protected generic segments and requires fan-out or dynamic ad children.
pub fn collapse_decide(c: CollapseSignals) -> Collapse {
    if !c.valid_depth || c.tainted || c.main_doc_or_html || c.allowed_ignoring_query {
        Collapse::Drop
    } else if c.static_anchored {
        Collapse::KeepTierA
    } else if !c.protected_segment && (c.inductive_fanout || c.dynamic_ad_children) {
        Collapse::CollapseTierB
    } else {
        Collapse::Drop
    }
}

// MARK: - Product-lattice URL allow/block overlap

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UrlOverlapSignals {
    pub host_allow_covers_block: bool,
    pub host_block_covers_allow: bool,
    pub path_allow_covers_block: bool,
    pub path_block_covers_allow: bool,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrlOverlap {
    Disjoint = 0,
    AllowedOut = 1,
    Conflict = 2,
}

/// Product-lattice decision for a block (H_b, P_b) against an allow (H_a, P_a).
/// Two keys intersect iff they intersect in both the host-suffix tree and the
/// path-prefix tree; AllowedOut holds iff the allow covers the block in both.
pub fn url_overlap_decide(s: UrlOverlapSignals) -> UrlOverlap {
    if s.host_allow_covers_block && s.path_allow_covers_block {
        UrlOverlap::AllowedOut
    } else if (s.host_allow_covers_block || s.host_block_covers_allow)
        && (s.path_allow_covers_block || s.path_block_covers_allow)
    {
        UrlOverlap::Conflict
    } else {
        UrlOverlap::Disjoint
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_ttl_for_every_pass_but_the_default() {
        use Verdict::*;
        for v in [PassDisabled, PassPaused, PassAppAlwaysAllow, PassAppAllow, PassUserAllow, PassException, PassListAllow] {
            assert!(verdict_short_ttl(v), "{v:?}");
        }
        for v in [PassDefault, BlockApp, BlockUser, BlockList] {
            assert!(!verdict_short_ttl(v), "{v:?}");
        }
    }

    #[test]
    fn a_mode_on_until_turned_off_lasts_ten_years() {
        // turn_on spells the number out for the proof extractor.
        let mut m = ModeState::new();
        m.turn_on(5, 0);
        assert_eq!(m.on_until, 5 + MODE_FOREVER_SECONDS);
    }
}
