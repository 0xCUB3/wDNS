//! guard_decide with an allow for a while checked before modes: the bug
//! laws/guard.test.mjs must refute.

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
    } else if g.stop_bypasses && !allowed && g.bypass_relay {
        Guard::Relay
    } else if g.stop_bypasses && !allowed && g.bypass_doh {
        Guard::EncryptedDns
    } else if g.temp_allow {
        Guard::AllowedForNow
    } else if g.mode_block {
        Guard::Mode
    } else {
        Guard::Lists
    }
}

