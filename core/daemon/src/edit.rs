//! Changes to settings.json that the command line and the Android app both
//! make, so each rule (a pause's limit, a mode's state, a list's id) is
//! written once. Each returns the new settings.

use crate::{clock, lists, paths};
use sha2::Digest;
use std::path::Path;
use wdns_core::domain;
use wdns_core::policy::{ModeState, Pause};
use wdns_core::settings::{CustomList, Mode, Resolver, Settings};

type Result<T> = std::result::Result<T, String>;

pub fn normalize(name: &str) -> Result<String> {
    domain::normalize(name.trim()).map_err(|_| format!("{name} isn't a domain"))
}

pub fn set_enabled(dir: &Path, on: bool) -> Result<Settings> {
    paths::update_settings(dir, |s| s.enabled = on)
}

/// Pauses for `minutes`, within the limit the policy sets.
pub fn pause(dir: &Path, minutes: u64) -> Result<Settings> {
    let mut p = Pause::new();
    p.pause(clock::now().now, minutes.saturating_mul(60));
    paths::update_settings(dir, |s| s.paused_until = p.until)
}

pub fn resume(dir: &Path) -> Result<Settings> {
    paths::update_settings(dir, |s| s.paused_until = 0)
}

pub fn block(dir: &Path, name: &str) -> Result<Settings> {
    let name = normalize(name)?;
    paths::update_settings(dir, |s| {
        s.allowed.retain(|d| *d != name);
        if !s.blocked.contains(&name) {
            s.blocked.push(name.clone());
        }
    })
}

pub fn allow(dir: &Path, name: &str) -> Result<Settings> {
    let name = normalize(name)?;
    paths::update_settings(dir, |s| {
        s.blocked.retain(|d| *d != name);
        if !s.allowed.contains(&name) {
            s.allowed.push(name.clone());
        }
    })
}

/// Removes the block and allow rules for `name`.
pub fn unblock(dir: &Path, name: &str) -> Result<Settings> {
    let name = normalize(name)?;
    paths::update_settings(dir, |s| {
        s.blocked.retain(|d| *d != name);
        s.allowed.retain(|d| *d != name);
    })
}

/// Allows `name` and its subdomains for `seconds`, dropping allows that
/// already ended, as the Mac app does.
pub fn allow_for(dir: &Path, name: &str, seconds: u64) -> Result<Settings> {
    let name = normalize(name)?;
    let now = clock::now().now;
    paths::update_settings(dir, |s| {
        s.allowed_until.retain(|_, until| *until > now);
        s.allowed_until.insert(name.clone(), now + seconds);
    })
}

pub fn end_allow_for(dir: &Path, name: &str) -> Result<Settings> {
    paths::update_settings(dir, |s| {
        s.allowed_until.remove(name);
    })
}

/// "cloudflare", "quad9", "system", an https:// address, tls://host or an
/// IP address.
pub fn resolver(choice: &str) -> Result<Resolver> {
    Ok(match choice {
        "cloudflare" => Resolver::Cloudflare {},
        "quad9" => Resolver::Quad9 {},
        "system" => Resolver::System {},
        url if url.starts_with("https://") => Resolver::Custom { url: url.into() },
        tls if tls.starts_with("tls://") => Resolver::Tls { server: tls["tls://".len()..].into() },
        ip if paths::parse_server(ip, 53).is_some() => Resolver::Plain { server: ip.into() },
        _ => return Err(format!("{choice} isn't a DNS server")),
    })
}

pub fn set_resolver(dir: &Path, choice: &str) -> Result<Settings> {
    let resolver = resolver(choice)?;
    paths::update_settings(dir, |s| s.resolver = resolver)
}

pub fn set_log_lookups(dir: &Path, on: bool) -> Result<Settings> {
    paths::update_settings(dir, |s| s.log_lookups = on)
}

pub fn add_mode(dir: &Path, name: &str, domains: &[&str]) -> Result<Settings> {
    let domains = domains.iter().map(|d| normalize(d)).collect::<Result<Vec<_>>>()?;
    let name = name.trim().to_string();
    if name.is_empty() || domains.is_empty() {
        return Err("a mode needs a name and a domain".into());
    }
    paths::update_settings(dir, |s| {
        s.modes.retain(|m| !m.name.eq_ignore_ascii_case(&name));
        let id = format!("{:x}", clock::now().now ^ 0x5744_4e53);
        s.modes.push(Mode { id, name: name.clone(), domains, ..Default::default() });
    })
}

pub fn remove_mode(dir: &Path, name: &str) -> Result<Settings> {
    paths::update_settings(dir, |s| s.modes.retain(|m| !m.name.eq_ignore_ascii_case(name)))
}

/// Turns the mode called `name` on for `seconds` (0: until turned off), or
/// off when None. Schedules are set in the Mac app; a mode turned off here
/// is off.
pub fn turn_mode(dir: &Path, name: &str, seconds: Option<u64>) -> Result<Settings> {
    let settings = paths::load_settings(dir);
    let Some(index) = settings.modes.iter().position(|m| m.name.eq_ignore_ascii_case(name)) else {
        return Err(format!("there's no mode called {name}"));
    };
    let now = clock::now().now;
    paths::update_settings(dir, |s| {
        let m = &mut s.modes[index];
        let mut state = ModeState { on_until: m.on_until, focus: m.focus, off_until: m.off_until };
        match seconds {
            Some(seconds) => state.turn_on(now, seconds),
            None => state.turn_off(now, 0),
        }
        (m.on_until, m.focus, m.off_until) = (state.on_until, state.focus, state.off_until);
    })
}

/// Validates a custom filter list HTTPS URL: `https://<host>...` with no
/// whitespace, control chars, or embedded credentials.
fn is_valid_https_url(url: &str) -> bool {
    if url.len() > 2000 || url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => {
            let Some((h, tail)) = v6.split_once(']') else { return false };
            if !tail.is_empty() && !tail.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok()) {
                return false;
            }
            h
        }
        None => authority
            .rsplit_once(':')
            .filter(|(_, port)| port.parse::<u16>().is_ok())
            .map_or(authority, |(h, _)| h),
    };
    !host.is_empty() && (host.contains('.') || host.contains(':'))
}

/// Adds a list from the catalog by id, or any list by its https address.
/// Returns the list's id.
pub fn add_list(dir: &Path, what: &str) -> Result<String> {
    let what = what.trim();
    let (id, custom) = if what.starts_with("https://") {
        if !is_valid_https_url(what) {
            return Err(format!("{what} isn't a valid https list address"));
        }
        // The id the apps and the iPhone server give the same address.
        let digest: String = sha2::Sha256::digest(what.as_bytes())[..8].iter().map(|b| format!("{b:02x}")).collect();
        (format!("url-{digest}"), Some(what.to_string()))
    } else if lists::catalog().iter().any(|l| l.id == what) {
        (what.to_string(), None)
    } else {
        return Err(format!("{what} isn't a list"));
    };
    paths::update_settings(dir, |s| {
        if let Some(url) = custom {
            if !s.custom_lists.iter().any(|c| c.id == id) {
                s.custom_lists.push(CustomList { id: id.clone(), url });
            }
        }
        if !s.selected_lists.contains(&id) {
            s.selected_lists.push(id.clone());
        }
    })?;
    Ok(id)
}

pub fn remove_list(dir: &Path, id: &str) -> Result<Settings> {
    paths::update_settings(dir, |s| {
        s.selected_lists.retain(|l| l != id);
        s.custom_lists.retain(|c| c.id != id);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_replace_each_other_and_an_allow_for_a_while_ends() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        block(d, "Example.org").unwrap();
        let s = allow(d, "example.org").unwrap();
        assert!(s.blocked.is_empty() && s.allowed == ["example.org"]);
        let s = allow_for(d, "x.com", 60).unwrap();
        assert!(s.allowed_until["x.com"] > clock::now().now);
        let s = end_allow_for(d, "x.com").unwrap();
        assert!(s.allowed_until.is_empty());
        assert!(block(d, "not a domain").is_err());
    }

    #[test]
    fn modes_turn_on_for_a_while_and_off() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        add_mode(d, "Work", &["reddit.com"]).unwrap();
        let s = turn_mode(d, "work", Some(600)).unwrap();
        assert!(wdns_core::filter::mode_on(&s.modes[0], clock::now()));
        let s = turn_mode(d, "Work", None).unwrap();
        assert!(!wdns_core::filter::mode_on(&s.modes[0], clock::now()));
        assert!(turn_mode(d, "Play", None).is_err());
    }

    #[test]
    fn lists_by_id_or_address() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        assert_eq!(add_list(d, "oisd-big").unwrap(), "oisd-big");
        let id = add_list(d, "  https://example.org/list.txt  ").unwrap();
        assert!(id.starts_with("url-"));
        let s = remove_list(d, "oisd-big").unwrap();
        assert_eq!(s.selected_lists, ["hagezi-pro", id.as_str()]);
        assert_eq!(s.custom_lists.len(), 1);
        assert_eq!(s.custom_lists[0].url, "https://example.org/list.txt");
        let s = remove_list(d, &id).unwrap();
        assert_eq!(s.selected_lists, ["hagezi-pro"]);
        assert!(s.custom_lists.is_empty());
        assert!(add_list(d, "nope").is_err());
        assert!(add_list(d, "http://example.org/list.txt").is_err());
        assert!(add_list(d, "https://").is_err());
        assert!(add_list(d, "https://user:pass@example.org/list.txt").is_err());
        assert!(add_list(d, "https://example.org/bad path").is_err());
    }
}
