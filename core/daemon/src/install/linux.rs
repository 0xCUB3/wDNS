//! Linux: a systemd service, and DNS pointed at it through
//! systemd-resolved (or /etc/resolv.conf where resolved isn't running).

use std::path::Path;
use std::process::Command;

const BINARY: &str = "/usr/local/bin/wdnsd";
const UNIT: &str = "/etc/systemd/system/wdnsd.service";
const RESOLVED_DROP_IN: &str = "/etc/systemd/resolved.conf.d/wdns.conf";
const RESOLV_CONF: &str = "/etc/resolv.conf";
const ADDRESS: &str = "127.0.0.153";

fn sh(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program).args(args).output().map_err(|e| format!("{program}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn resolved_active() -> bool {
    sh("systemctl", &["is-active", "--quiet", "systemd-resolved"]).is_ok()
}

/// The DNS servers in use now, wDNS's own left out.
fn current_servers() -> Vec<String> {
    let text = if resolved_active() {
        sh("resolvectl", &["dns"]).unwrap_or_default()
    } else {
        std::fs::read_to_string(RESOLV_CONF).unwrap_or_default()
    };
    let mut servers: Vec<String> = text
        .split_whitespace()
        .filter_map(|w| w.parse::<std::net::IpAddr>().ok())
        .filter(|ip| !ip.is_loopback())
        .map(|ip| ip.to_string())
        .collect();
    servers.dedup();
    servers
}

pub fn install(dir: &Path) -> Result<(), String> {
    if !Path::new("/run/systemd/system").exists() {
        return Err("this needs systemd. Without it, run `wdnsd run` from your init system and point DNS at 127.0.0.153.".into());
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e} (run as root)", dir.display()))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    if exe != Path::new(BINARY) {
        let staging = format!("{BINARY}.new");
        std::fs::copy(&exe, &staging).map_err(|e| format!("{staging}: {e} (run as root)"))?;
        std::fs::rename(&staging, BINARY).map_err(|e| format!("{BINARY}: {e} (run as root)"))?;
    }
    let servers = current_servers();
    if !servers.is_empty() {
        wdns_daemon::paths::write_json(&wdns_daemon::paths::system_file(dir), &servers).map_err(|e| e.to_string())?;
    }
    std::fs::write(
        UNIT,
        format!(
            "[Unit]\nDescription=wDNS\nAfter=network.target\nBefore=nss-lookup.target\nWants=nss-lookup.target\n\n\
             [Service]\nExecStart={BINARY} run\nRestart=always\nRestartSec=1\n\n\
             [Install]\nWantedBy=multi-user.target\n"
        ),
    )
    .map_err(|e| format!("{UNIT}: {e} (run as root)"))?;
    sh("systemctl", &["daemon-reload"])?;
    sh("systemctl", &["enable", "wdnsd"])?;
    sh("systemctl", &["restart", "wdnsd"])?;
    if let Err(e) = wait_until_answering() {
        let _ = sh("systemctl", &["disable", "--now", "wdnsd"]);
        let logs = sh("journalctl", &["-u", "wdnsd", "-n", "8", "--no-pager", "-o", "cat"]).unwrap_or_default();
        return Err(if logs.trim().is_empty() { e } else { format!("{e}
Recent logs:
{}", logs.trim()) });
    }
    if resolved_active() {
        std::fs::create_dir_all("/etc/systemd/resolved.conf.d").map_err(|e| e.to_string())?;
        // ~. sends every name to wDNS except the network's own local names,
        // which resolved keeps sending to the network (split DNS).
        std::fs::write(RESOLVED_DROP_IN, format!("[Resolve]\nDNS={ADDRESS}\nDomains=~.\n")).map_err(|e| e.to_string())?;
        sh("systemctl", &["restart", "systemd-resolved"])?;
    } else {
        let backup = dir.join("resolv.conf.before-wdns");
        if !backup.exists() {
            std::fs::copy(RESOLV_CONF, &backup).map_err(|e| e.to_string())?;
        }
        std::fs::write(RESOLV_CONF, format!("# wDNS (wdnsd uninstall puts the previous file back)\nnameserver {ADDRESS}\n"))
            .map_err(|e| e.to_string())?;
        if sh("systemctl", &["is-active", "--quiet", "NetworkManager"]).is_ok() {
            eprintln!("wdnsd: NetworkManager is active without systemd-resolved; it may overwrite /etc/resolv.conf on network change. Set dns=none in NetworkManager.conf or point NetworkManager DNS at {ADDRESS}.");
        }
    }
    println!("wDNS is running and this computer's DNS goes through it. Run wdnsd status to check.");
    Ok(())
}

pub fn uninstall(dir: &Path) -> Result<(), String> {
    if Path::new(RESOLVED_DROP_IN).exists() {
        std::fs::remove_file(RESOLVED_DROP_IN).map_err(|e| e.to_string())?;
        let _ = sh("systemctl", &["restart", "systemd-resolved"]);
    }
    let backup = dir.join("resolv.conf.before-wdns");
    if backup.exists() {
        std::fs::copy(&backup, RESOLV_CONF).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(backup);
    }
    let _ = sh("systemctl", &["disable", "--now", "wdnsd"]);
    let _ = std::fs::remove_file(UNIT);
    let _ = sh("systemctl", &["daemon-reload"]);
    println!("wDNS is stopped and DNS is back to how it was. Your settings stay in {}.", dir.display());
    Ok(())
}

/// The service answers its self-test name before DNS is pointed at it.
fn wait_until_answering() -> Result<(), String> {
    let query = wdns_core::dns::query(0x5753, wdns_core::filter::SELF_TEST_NAME, wdns_core::dns::TYPE_A);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    socket.set_read_timeout(Some(std::time::Duration::from_millis(500))).ok();
    let mut buf = [0u8; 512];
    for _ in 0..20 {
        let _ = socket.send_to(&query, (ADDRESS, 53));
        if socket.recv_from(&mut buf).is_ok() {
            return Ok(());
        }
    }
    Err("the service didn't start answering; see journalctl -u wdnsd. DNS wasn't changed.".into())
}
