//! The proxy's extra protections, decided from names and answers:
//! - CNAME cloaking: a first-party name pointing at a blocked tracker
//!   (checked by the caller with `dns::answers` and the matcher).
//! - DNS rebinding: a public name answering with an address on your own
//!   network or this Mac, the first step of attacks on routers and local
//!   services from a web page.
//! - Bypasses: names apps look up before they stop using wDNS, such as a
//!   browser's own encrypted DNS or iCloud Private Relay.
//! - Schedules: whether a weekly time window covers a moment.

use crate::domain::suffixes;
use std::net::IpAddr;

/// Public names that legitimately answer with local addresses.
const REBINDING_EXCEPTIONS: &[&str] = &[
    "plex.direct",  // Plex's per-server certificates for LAN addresses
    "nip.io", "sslip.io", "localtest.me", "lvh.me", // names that echo an address
    "local", "lan", "home", "home.arpa", "internal", "localhost", "test", "invalid",
    "in-addr.arpa", "ip6.arpa",
];

/// An address on this device or a private network.
pub fn is_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
                // 100.64.0.0/10, carrier-grade NAT and Tailscale
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments()[0];
            v6.is_loopback() || v6.is_unspecified()
                || (seg & 0xfe00) == 0xfc00 // unique local
                || (seg & 0xffc0) == 0xfe80 // link local
                || v6.to_ipv4_mapped().is_some_and(|v4| is_local(&IpAddr::V4(v4)))
        }
    }
}

/// Whether answering `name` with `addresses` looks like DNS rebinding: a
/// local address for a public name. 0.0.0.0 is how other blockers say
/// "blocked", so it doesn't count.
pub fn rebinds(name: &str, addresses: &[IpAddr]) -> bool {
    if suffixes(name).any(|s| REBINDING_EXCEPTIONS.contains(&s)) || !name.contains('.') {
        return false;
    }
    addresses.iter().any(|ip| is_local(ip) && !ip.is_unspecified())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Bypass {
    /// Firefox turns its own encrypted DNS off when this name doesn't exist.
    Firefox = 1,
    /// iCloud Private Relay turns off for the network when these don't exist.
    PrivateRelay = 2,
    /// A public encrypted DNS service an app or browser would use instead.
    EncryptedDns = 3,
}

const ENCRYPTED_DNS: &[&str] = &[
    "dns.google", "dns.google.com", "8888.google", "cloudflare-dns.com", "dns.cloudflare.com",
    "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "doh.opendns.com",
    "doh.familyshield.opendns.com", "dns.nextdns.io", "dns.adguard.com", "dns.adguard-dns.com",
    "dns-family.adguard.com", "doh.cleanbrowsing.org", "dns.controld.com", "freedns.controld.com",
    "doh.mullvad.net", "dns.mullvad.net", "ordns.he.net", "doh.dns.sb", "dns.twnic.tw",
    "doh.xfinity.com", "doh.libredns.gr", "dns.alidns.com", "doh.pub", "dns.digitale-gesellschaft.ch",
    "dns0.eu", "zero.dns0.eu", "kids.dns0.eu", "dns.rethinkdns.com", "sky.rethinkdns.com",
    "basic.rethinkdns.com", "doh.ffmuc.net", "dns.switch.ch", "doh.applied-privacy.net",
];

/// Whether looking up `name` is a step toward bypassing wDNS.
pub fn bypass(name: &str) -> Option<Bypass> {
    match name {
        "use-application-dns.net" => Some(Bypass::Firefox),
        "mask.icloud.com" | "mask-h2.icloud.com" | "mask-canary.icloud.com" => Some(Bypass::PrivateRelay),
        _ => suffixes(name).any(|s| ENCRYPTED_DNS.contains(&s)).then_some(Bypass::EncryptedDns),
    }
}

/// Whether a weekly window covers `weekday` (0 Sunday … 6 Saturday) at
/// `minute` of the day. `days` is a bit per weekday the window starts on;
/// `start` and `end` are minutes of the day. A window that ends at or
/// before it starts runs past midnight into the next day.
pub fn schedule_active(days: u8, start: u16, end: u16, weekday: u8, minute: u16) -> bool {
    let on = |d: u8| days & (1 << (d % 7)) != 0;
    crate::policy::window_covers(start, end, minute, on(weekday), on((weekday + 6) % 7))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn rebinding_is_a_public_name_with_a_local_address() {
        for local in ["192.168.1.1", "10.0.0.5", "127.0.0.1", "169.254.1.1", "100.100.100.100", "fd00::1", "fe80::1", "::1", "::ffff:192.168.0.1"] {
            assert!(rebinds("evil.example.com", &[ip(local)]), "{local}");
        }
        assert!(!rebinds("example.com", &[ip("93.184.216.34"), ip("2606:2800::1")]));
        // Blocked answers from another blocker, local names, and known services.
        assert!(!rebinds("ads.example.com", &[ip("0.0.0.0")]));
        assert!(!rebinds("nas.local", &[ip("192.168.1.5")]));
        assert!(!rebinds("printer", &[ip("192.168.1.9")]));
        assert!(!rebinds("192-168-1-5.abc.plex.direct", &[ip("192.168.1.5")]));
        assert!(!rebinds("router.home.arpa", &[ip("192.168.1.1")]));
    }

    #[test]
    fn bypass_names() {
        assert_eq!(bypass("use-application-dns.net"), Some(Bypass::Firefox));
        assert_eq!(bypass("mask-h2.icloud.com"), Some(Bypass::PrivateRelay));
        assert_eq!(bypass("chrome.cloudflare-dns.com"), Some(Bypass::EncryptedDns));
        assert_eq!(bypass("dns.google"), Some(Bypass::EncryptedDns));
        assert_eq!(bypass("google.com"), None);
        assert_eq!(bypass("icloud.com"), None);
        assert_eq!(bypass("notcloudflare-dns.com"), None);
    }

    #[test]
    fn schedules_include_start_exclude_end_and_wrap_midnight() {
        let weekdays = 0b0111110; // Monday to Friday
        assert!(schedule_active(weekdays, 9 * 60, 17 * 60, 1, 9 * 60));
        assert!(!schedule_active(weekdays, 9 * 60, 17 * 60, 1, 17 * 60));
        assert!(!schedule_active(weekdays, 9 * 60, 17 * 60, 0, 12 * 60));
        // 22:00 to 07:00 starting Friday runs into Saturday morning, not Sunday's.
        let friday = 1 << 5;
        assert!(schedule_active(friday, 22 * 60, 7 * 60, 5, 23 * 60));
        assert!(schedule_active(friday, 22 * 60, 7 * 60, 6, 6 * 60));
        assert!(!schedule_active(friday, 22 * 60, 7 * 60, 6, 23 * 60));
        assert!(!schedule_active(friday, 22 * 60, 7 * 60, 5, 6 * 60));
        assert!(schedule_active(friday, 0, 0, 5, 3));
    }
}
