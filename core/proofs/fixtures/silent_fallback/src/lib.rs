//! Broken on purpose: Health falls back to plaintext once degraded without
//! the user choosing it. proofs/laws/health.test.mjs asserts this is refuted.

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

    /// Plaintext only for the system upstream chosen on purpose, or while
    /// degraded under a fallback the user chose.
    fn reroute(&mut self) {
        self.route = if self.upstream == Upstream::System || self.degraded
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

