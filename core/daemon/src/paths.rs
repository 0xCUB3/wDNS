//! Where wDNS keeps its files, and reading and writing them.

use serde::Serialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use wdns_core::settings::Settings;

/// `WDNS_DIR`, else /var/lib/wdns on Linux and %ProgramData%\wDNS on Windows.
pub fn dir() -> PathBuf {
    if let Some(d) = std::env::var_os("WDNS_DIR") {
        return PathBuf::from(d);
    }
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData").map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
        base.join("wDNS")
    } else {
        PathBuf::from("/var/lib/wdns")
    }
}

pub fn settings(dir: &Path) -> PathBuf {
    dir.join("settings.json")
}

pub fn status(dir: &Path) -> PathBuf {
    dir.join("status.json")
}

/// The DNS servers the system used before wDNS took over: the "System"
/// resolver choice and the fallback when encrypted DNS is down.
pub fn system_file(dir: &Path) -> PathBuf {
    dir.join("system-dns.json")
}

pub fn system_servers(dir: &Path) -> Vec<SocketAddr> {
    let saved: Vec<String> = std::fs::read(system_file(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut servers: Vec<SocketAddr> = saved.iter().filter_map(|s| parse_server(s, 53)).collect();
    if servers.is_empty() {
        // Nothing saved: public plaintext resolvers rather than none.
        servers = vec!["1.1.1.1:53".parse().unwrap(), "9.9.9.9:53".parse().unwrap()];
    }
    servers
}

/// "1.2.3.4", "1.2.3.4:5353", "::1", "[::1]:5353".
pub fn parse_server(text: &str, default_port: u16) -> Option<SocketAddr> {
    let text = text.trim();
    text.parse::<SocketAddr>()
        .ok()
        .or_else(|| text.parse::<std::net::IpAddr>().ok().map(|ip| SocketAddr::new(ip, default_port)))
}

/// The settings, or the defaults (protection on) when there are none yet.
pub fn load_settings(dir: &Path) -> Settings {
    match std::fs::read_to_string(settings(dir)) {
        Ok(text) => Settings::from_json(&text).unwrap_or_else(|e| {
            eprintln!("settings.json: {e}; keeping the defaults");
            Settings { enabled: true, ..Default::default() }
        }),
        Err(_) => Settings { enabled: true, ..Default::default() },
    }
}

/// Writes `value` as JSON, atomically.
pub fn write_json<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    std::fs::rename(tmp, path)
}

/// Changes the settings file, keeping keys this side doesn't know (the
/// Mac and iPhone apps' own settings, if the file came from one).
pub fn update_settings(dir: &Path, change: impl FnOnce(&mut Settings)) -> Result<Settings, String> {
    let path = settings(dir);
    let mut raw: serde_json::Map<String, serde_json::Value> = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut s = load_settings(dir);
    change(&mut s);
    let known = serde_json::to_value(&s).map_err(|e| e.to_string())?;
    if let serde_json::Value::Object(known) = known {
        raw.extend(known);
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    write_json(&path, &raw).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updating_settings_keeps_keys_only_the_apps_use() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(settings(dir.path()), r#"{"enabled":true,"trackerAlerts":false,"blocked":["a.com"]}"#).unwrap();
        update_settings(dir.path(), |s| s.blocked.push("b.com".into())).unwrap();
        let raw: serde_json::Value = serde_json::from_slice(&std::fs::read(settings(dir.path())).unwrap()).unwrap();
        assert_eq!(raw["trackerAlerts"], false);
        assert_eq!(raw["blocked"], serde_json::json!(["a.com", "b.com"]));
        assert_eq!(load_settings(dir.path()).blocked, ["a.com", "b.com"]);
    }

    #[test]
    fn no_settings_file_means_protection_on() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_settings(dir.path()).enabled);
        assert_eq!(parse_server("::1", 53), Some("[::1]:53".parse().unwrap()));
        assert_eq!(parse_server("10.0.0.1:5353", 53), Some("10.0.0.1:5353".parse().unwrap()));
        assert_eq!(parse_server("dns.example", 53), None);
    }
}
