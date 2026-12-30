//! wdnsd: wDNS for Linux and Windows.

mod install;

use std::process::ExitCode;
use wdns_daemon::{clock, edit, lists, paths, server, Service, Status};

const HELP: &str = "wdnsd: wDNS for Linux and Windows

Usage:
  wdnsd install              start wDNS now and at every startup, and point this computer's DNS at it
  wdnsd uninstall            stop wDNS and give DNS back to the system
  wdnsd status               whether you're protected, and what's blocked
  wdnsd on | off             turn protection on or off
  wdnsd pause [minutes]      stop blocking for a while (5 minutes unless given, a day at most)
  wdnsd resume               end a pause
  wdnsd block <domain>       block a domain and its subdomains
  wdnsd allow <domain>       allow a domain and its subdomains, even if a list blocks it
  wdnsd unblock <domain>     remove a block or allow rule
  wdnsd server <choice>      where lookups go: cloudflare, quad9, an https:// address (DNS over
                             HTTPS), tls://host (DNS over TLS), an IP address, or system
  wdnsd modes                your modes, and which are on
  wdnsd mode add <name> <domain>...    a mode that blocks these domains while it's on
  wdnsd mode on <name> [minutes] | off <name> | remove <name>
  wdnsd lists                the lists you can choose and the ones you use
  wdnsd lists add <id|https URL> | remove <id>
  wdnsd update               download the lists again now
  wdnsd log [count]          the latest blocked lookups
  wdnsd check <domain>       what wDNS does with a domain, and why
  wdnsd run                  run in the foreground (what the service runs)

Files are in /var/lib/wdns on Linux and %ProgramData%\\wDNS on Windows (WDNS_DIR to change).
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&words) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if e.contains("Permission denied") || e.contains("Access is denied") {
                eprintln!("wdnsd: {e} (try running with sudo / as Administrator)");
            } else {
                eprintln!("wdnsd: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(words: &[&str]) -> Result<(), String> {
    let dir = paths::dir();
    match words {
        ["run"] => foreground(),
        ["service"] => install::service_main(),
        ["install"] => install::install(&dir),
        ["uninstall"] => install::uninstall(&dir),
        ["status"] | [] => status(&dir),
        ["on"] => done(edit::set_enabled(&dir, true), "Protection is on."),
        ["off"] => done(edit::set_enabled(&dir, false), "Protection is off."),
        ["pause"] => pause(&dir, 5),
        ["pause", minutes] => pause(&dir, minutes.parse().map_err(|_| format!("{minutes} isn't a number of minutes"))?),
        ["resume"] => done(edit::resume(&dir), "Blocking again."),
        ["block", name] => done(edit::block(&dir, name), &format!("Blocked {} and its subdomains.", edit::normalize(name)?)),
        ["allow", name] => done(edit::allow(&dir, name), &format!("Allowed {} and its subdomains.", edit::normalize(name)?)),
        ["unblock", name] => done(edit::unblock(&dir, name), &format!("Removed the rules for {}.", edit::normalize(name)?)),
        ["server", choice] => done(edit::set_resolver(&dir, choice).map_err(|e| format!("{e}. Run wdnsd help.")), "Done."),
        ["modes"] => show_modes(&dir),
        ["mode", "add", name, domains @ ..] if !domains.is_empty() => {
            done(edit::add_mode(&dir, name, domains), "Added. Turn it on with wdnsd mode on.")
        }
        ["mode", "on", name] => turn_mode(&dir, name, Some(0)),
        ["mode", "on", name, minutes] => {
            let minutes: u64 = minutes.parse().map_err(|_| format!("{minutes} isn't a number of minutes"))?;
            turn_mode(&dir, name, Some(minutes.max(1) * 60))
        }
        ["mode", "off", name] => turn_mode(&dir, name, None),
        ["mode", "remove", name] => done(edit::remove_mode(&dir, name), "Removed."),
        ["lists"] => show_lists(&dir),
        ["lists", "add", what] => {
            let id = edit::add_list(&dir, what).map_err(|e| format!("{e}. Run wdnsd lists to see them, or give an https address."))?;
            println!("Added {id}. It downloads within a minute.");
            Ok(())
        }
        ["lists", "remove", id] => done(edit::remove_list(&dir, id), "Removed. The lists update within a minute."),
        ["update"] => {
            let service = Service::open(&dir).map_err(|e| e.to_string())?;
            service.sync_lists(true)?;
            println!("Lists updated. The running service picks them up within 30 minutes, or restart it.");
            Ok(())
        }
        ["log"] => show_log(&dir, 30),
        ["log", count] => show_log(&dir, count.parse().map_err(|_| format!("{count} isn't a number"))?),
        ["check", name] => check(&dir, name),
        ["help" | "-h" | "--help"] => {
            print!("{HELP}");
            Ok(())
        }
        _ => Err(format!("unknown command. Run wdnsd help.\n\n{HELP}")),
    }
}

/// Runs the service in this process until it's stopped.
pub fn foreground() -> Result<(), String> {
    let service = Service::open(&paths::dir()).map_err(|e| e.to_string())?;
    service.run_background();
    let addresses = match std::env::var("WDNS_LISTEN") {
        Ok(text) => text.split(',').filter_map(|a| paths::parse_server(a, 53)).collect(),
        Err(_) => server::default_addresses(),
    };
    server::serve(service, &addresses).map_err(|e| format!("can't listen on {addresses:?}: {e}"))
}



fn done(result: Result<wdns_core::settings::Settings, String>, message: &str) -> Result<(), String> {
    result?;
    println!("{message}");
    Ok(())
}

fn pause(dir: &std::path::Path, minutes: u64) -> Result<(), String> {
    let now = clock::now().now;
    let minutes = (edit::pause(dir, minutes)?.paused_until - now) / 60;
    println!("Paused for {minutes} minute{}.", if minutes == 1 { "" } else { "s" });
    Ok(())
}

fn status(dir: &std::path::Path) -> Result<(), String> {
    let settings = paths::load_settings(dir);
    let status: Option<Status> = std::fs::read(paths::status(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let now = clock::now().now;
    let running = status.as_ref().is_some_and(|s| now.saturating_sub(s.updated) < 30);
    let headline = if !running {
        if status.is_some() {
            if cfg!(windows) {
                "Not running (service may have stopped). Check Windows Services / Event Viewer or run wdnsd install."
            } else {
                "Not running (service may have stopped). Check `systemctl status wdnsd` or run sudo wdnsd install."
            }
        } else {
            "Not running. Run wdnsd install (as root or an administrator)."
        }
    } else if !settings.enabled {
        "Off."
    } else if settings.paused_until > now {
        "Paused."
    } else if settings.off_on_network.is_some() {
        "Off on this network."
    } else {
        "Protected."
    };
    println!("{headline}");
    if settings.paused_until > now {
        let minutes = (settings.paused_until - now).div_ceil(60);
        println!("Blocking again in {minutes} minute{}.", if minutes == 1 { "" } else { "s" });
    }
    if let Some(s) = status.filter(|_| running) {
        println!("{} lookups, {} blocked since it started.", s.lookups, s.blocked);
        println!("{} domains on your lists.", s.blocked_domains);
        if s.resolver_degraded {
            println!(
                "Your DNS server isn't answering{}.",
                if s.plaintext { "; using the network's DNS until it does" } else { "; lookups fail until it does" }
            );
        }
        if let Some(e) = s.error {
            println!("List updates failed: {e}");
        }
    }
    Ok(())
}


fn show_modes(dir: &std::path::Path) -> Result<(), String> {
    let settings = paths::load_settings(dir);
    if settings.modes.is_empty() {
        println!("No modes. Add one with wdnsd mode add <name> <domain>...");
    }
    let clock = clock::now();
    for m in &settings.modes {
        let on = wdns_core::filter::mode_on(m, clock);
        println!("{} {:<16} {}", if on { "on " } else { "   " }, m.name, m.domains.join(" "));
    }
    Ok(())
}


fn turn_mode(dir: &std::path::Path, name: &str, seconds: Option<u64>) -> Result<(), String> {
    let s = edit::turn_mode(dir, name, seconds).map_err(|e| format!("{e}. Run wdnsd modes."))?;
    let name = s.modes.iter().find(|m| m.name.eq_ignore_ascii_case(name)).map_or(name, |m| m.name.as_str());
    println!("{name} is {}.", if seconds.is_some() { "on" } else { "off" });
    Ok(())
}

fn show_lists(dir: &std::path::Path) -> Result<(), String> {
    let settings = paths::load_settings(dir);
    for l in lists::catalog() {
        let mark = if settings.selected_lists.contains(&l.id) { "on " } else { "   " };
        println!("{mark} {:<24} {} by {}{}", l.id, l.name, l.maintainer, if l.recommended { " (recommended)" } else { "" });
    }
    for c in &settings.custom_lists {
        let mark = if settings.selected_lists.contains(&c.id) { "on " } else { "   " };
        println!("{mark} {:<24} {}", c.id, c.url);
    }
    println!("\nwdnsd lists add <id> to use one.");
    Ok(())
}


fn show_log(dir: &std::path::Path, count: usize) -> Result<(), String> {
    let events = wdns_daemon::log::LookupLog::read(&dir.join("log.jsonl"));
    let events: Vec<_> = events.iter().rev().take(count).collect();
    if events.is_empty() {
        println!("Nothing blocked yet.");
    }
    for e in events.into_iter().rev() {
        let time = chrono::DateTime::from_timestamp(e.time as i64, 0)
            .map(|t| t.with_timezone(&chrono::Local).format("%H:%M:%S").to_string())
            .unwrap_or_default();
        let what = if e.blocked() { "blocked" } else { "allowed" };
        let why = e.reason.as_deref().map(|r| format!(" ({r})")).unwrap_or_default();
        println!("{time}  {what}  {}{why}", e.name);
    }
    Ok(())
}

fn check(dir: &std::path::Path, name: &str) -> Result<(), String> {
    let name = edit::normalize(name)?;
    let service = Service::open(dir).map_err(|e| e.to_string())?;
    let query = wdns_core::dns::query(1, &name, wdns_core::dns::TYPE_A);
    let (verdict, reason, rewritten) = match service.filter.plan(&query, &name, "", clock::now()) {
        wdns_core::filter::Plan::Answer { verdict, reason, response, .. } => {
            let rw = verdict == wdns_core::policy::Verdict::PassDefault
                && wdns_core::dns::answers(&response).is_ok_and(|a| !a.addresses.is_empty());
            (verdict, reason, rw)
        }
        wdns_core::filter::Plan::Forward { verdict, .. } => (verdict, None, false),
    };
    use wdns_core::policy::Verdict::*;
    let text = if rewritten {
        "answered by a local rewrite".to_string()
    } else {
        match verdict {
            PassDefault => "allowed: no list or rule blocks it".to_string(),
            PassDisabled => "allowed: protection is off".into(),
            PassPaused => "allowed: paused".into(),
            PassUserAllow => "allowed: you allowed it".into(),
            PassException => "allowed: kept working on purpose (an exception)".into(),
            PassListAllow => "allowed: a list allows it".into(),
            PassAppAlwaysAllow | PassAppAllow => "allowed by an app rule".into(),
            BlockUser => match reason {
                Some(r) if r.starts_with("mode:") => format!("blocked by the mode {}", &r[5..]),
                _ => "blocked: you blocked it".into(),
            },
            BlockList => match reason.as_deref() {
                Some("bypass:doh") => "blocked: encrypted-DNS bypass guard".into(),
                Some("bypass:firefox") => "blocked: Firefox DoH canary guard".into(),
                Some("bypass:relay") => "blocked: Private Relay canary guard".into(),
                _ => "blocked by your lists".into(),
            },
            BlockApp => "blocked by an app rule".into(),
        }
    };
    println!("{name} is {text}.");
    let settings = service.settings();
    let lists: Vec<(String, String)> = settings
        .selected_lists
        .iter()
        .filter_map(|id| Some((id.clone(), std::fs::read_to_string(dir.join("lists").join(format!("{id}.txt"))).ok()?)))
        .collect();
    for e in wdns_core::set::explain(&name, lists.iter().map(|(a, b)| (a.as_str(), b.as_str()))) {
        if let Some(entry) = e.block {
            println!("  {} blocks it ({entry})", e.id);
        }
        if let Some(entry) = e.allow {
            println!("  {} allows it ({entry})", e.id);
        }
    }
    Ok(())
}
