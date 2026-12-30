//! The user's settings, read from the JSON the apps write (Settings.swift)
//! and that the daemon and Android keep in the same shape. A missing key
//! keeps its default, so adding a setting never resets the others; keys
//! this side doesn't use are ignored.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub enabled: bool,
    /// Unix seconds; filtering resumes then. 0 when not paused.
    pub paused_until: u64,
    pub resolver: Resolver,
    pub fallback: Fallback,
    pub selected_lists: Vec<String>,
    pub custom_lists: Vec<CustomList>,
    pub blocked: Vec<String>,
    pub allowed: Vec<String>,
    pub apps: Vec<AppRule>,
    pub exceptions_enabled: bool,
    pub disabled_exceptions: Vec<String>,
    pub update_interval_hours: u32,
    pub log_lookups: bool,
    pub rewrites: Vec<Rewrite>,
    /// Domains allowed until a time (Unix seconds).
    pub allowed_until: BTreeMap<String, u64>,
    pub modes: Vec<Mode>,
    pub stop_bypasses: bool,
    pub block_rebinding: bool,
    #[serde(rename = "uncloakCNAMEs")]
    pub uncloak_cnames: bool,
    /// The Wi-Fi network wDNS is off on right now, if any.
    pub off_on_network: Option<String>,
    /// Mac (macOS 26+): opt-in zero-MITM URL-path filtering via NEURLFilter.
    pub url_path_filtering: bool,
    /// Master kill switch disabling non-local features (URL-path PIR filter, etc.).
    pub local_only: bool,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            enabled: false,
            paused_until: 0,
            resolver: Resolver::Cloudflare {},
            fallback: Fallback::Refuse,
            selected_lists: vec!["hagezi-pro".into()],
            custom_lists: vec![],
            blocked: vec![],
            allowed: vec![],
            apps: vec![],
            exceptions_enabled: true,
            disabled_exceptions: vec![],
            update_interval_hours: 24,
            log_lookups: false,
            rewrites: vec![],
            allowed_until: BTreeMap::new(),
            modes: vec![],
            stop_bypasses: true,
            block_rebinding: true,
            uncloak_cnames: true,
            off_on_network: None,
            url_path_filtering: false,
            local_only: false,
        }
    }
}

/// Swift's synthesized coding of an enum with values: `{"custom":{"_0":…}}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Resolver {
    Cloudflare {},
    Quad9 {},
    Custom {
        #[serde(rename = "_0")]
        url: String,
    },
    Tls {
        #[serde(rename = "_0")]
        server: String,
    },
    Plain {
        #[serde(rename = "_0")]
        server: String,
    },
    System {},
}

impl Default for Resolver {
    fn default() -> Resolver {
        Resolver::Cloudflare {}
    }
}

impl Resolver {
    /// The DNS-over-HTTPS address, for the encrypted choices that use it.
    pub fn doh_url(&self) -> Option<&str> {
        match self {
            Resolver::Cloudflare {} => Some("https://1.1.1.1/dns-query"),
            Resolver::Quad9 {} => Some("https://9.9.9.9/dns-query"),
            Resolver::Custom { url } => Some(url),
            _ => None,
        }
    }

    /// The host of the encrypted resolver the user typed in, which must
    /// never be answered as a bypass.
    pub fn host(&self) -> Option<String> {
        let text = match self {
            Resolver::Custom { url } => url.split_once("://").map_or(url.as_str(), |(_, rest)| rest),
            Resolver::Tls { server } => server,
            _ => return None,
        };
        let host = text.split(['/', '?', '#']).next().unwrap_or("");
        let host = match host.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or(""),
            None => host.rsplit_once(':').filter(|(_, port)| port.parse::<u16>().is_ok()).map_or(host, |(h, _)| h),
        };
        (!host.is_empty()).then(|| host.to_ascii_lowercase())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Fallback {
    #[default]
    Refuse,
    System,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomList {
    pub id: String,
    pub url: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AppMode {
    #[default]
    Standard,
    AlwaysAllow,
    BlockInternet,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppRule {
    pub app: String,
    pub name: String,
    pub mode: AppMode,
    pub allow: Vec<String>,
    pub block: Vec<String>,
}

impl Default for AppRule {
    fn default() -> AppRule {
        AppRule { app: String::new(), name: String::new(), mode: AppMode::Standard, allow: vec![], block: vec![] }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rewrite {
    pub name: String,
    pub address: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Schedule {
    /// Bit 0 Sunday … bit 6 Saturday: the days the window starts on.
    pub days: u8,
    pub start: u16,
    pub end: u16,
}

impl Default for Schedule {
    fn default() -> Schedule {
        Schedule { days: 0b0111110, start: 9 * 60, end: 17 * 60 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Mode {
    pub id: String,
    pub name: String,
    pub symbol: String,
    pub domains: Vec<String>,
    pub apps: Vec<String>,
    pub schedule: Option<Schedule>,
    pub on_until: u64,
    pub focus: bool,
    pub off_until: u64,
}

impl Default for Mode {
    fn default() -> Mode {
        Mode {
            id: String::new(),
            name: String::new(),
            symbol: "moon".into(),
            domains: vec![],
            apps: vec![],
            schedule: None,
            on_until: 0,
            focus: false,
            off_until: 0,
        }
    }
}

impl Settings {
    pub fn from_json(json: &str) -> Result<Settings, String> {
        serde_json::from_str(json).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_swift_writes_and_keeps_defaults_for_missing_keys() {
        let json = r#"{"enabled":true,"resolver":{"custom":{"_0":"https:\/\/dns.example.net:8443\/dns-query"}},
            "modes":[{"id":"a","name":"Work","domains":["x.com"],"schedule":{"days":62,"start":540,"end":1020},"onUntil":5}],
            "uncloakCNAMEs":false,"fallback":"system","apps":[{"app":"com.a","name":"A","mode":"blockInternet"}],
            "someFutureKey":1}"#;
        let s = Settings::from_json(json).unwrap();
        assert!(s.enabled && !s.uncloak_cnames && s.stop_bypasses);
        assert_eq!(s.resolver.host().as_deref(), Some("dns.example.net"));
        assert_eq!(s.fallback, Fallback::System);
        assert_eq!(s.apps[0].mode, AppMode::BlockInternet);
        assert_eq!(s.modes[0].schedule, Some(Schedule { days: 62, start: 540, end: 1020 }));
        assert_eq!(s.selected_lists, vec!["hagezi-pro"]);
        assert_eq!(Settings::from_json("{}").unwrap(), Settings::default());
        assert_eq!(Resolver::Tls { server: "[2606:4700::1111]:853".into() }.host().as_deref(), Some("2606:4700::1111"));
        assert_eq!(Resolver::Tls { server: "dns.quad9.net".into() }.host().as_deref(), Some("dns.quad9.net"));
    }
}
