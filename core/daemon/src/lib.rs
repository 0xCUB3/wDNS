//! wDNS outside Apple's platforms: the same filter (wdns-core's `filter`)
//! with its own networking. `Service` answers DNS messages; `server` serves
//! them on a local address for Linux and Windows; Android hands it the
//! queries its local VPN catches.
//!
//! Everything lives in one folder (`paths::dir`): settings.json in the
//! same shape the Mac and iPhone apps write, the downloaded lists, the
//! snapshot, the lookup log and status.json for the command line.

pub mod clock;
pub mod edit;
pub mod lists;
pub mod log;
pub mod paths;
pub mod server;
pub mod upstream;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use wdns_core::dns;
use wdns_core::filter::{Filter, Plan};
use wdns_core::policy::Verdict;
use wdns_core::settings::Settings;

pub use log::LookupEvent;

pub struct Service {
    pub dir: PathBuf,
    pub filter: Filter,
    pub upstream: upstream::Upstream,
    pub log: log::LookupLog,
    lists: lists::Lists,
    settings_stamp: Mutex<Option<SystemTime>>,
    stop: AtomicBool,
    stop_hooks: Mutex<Vec<Box<dyn Fn() + Send + Sync>>>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct Status {
    pub running_since: u64,
    pub updated: u64,
    pub enabled: bool,
    pub paused: bool,
    pub generation: u64,
    pub blocked_domains: u64,
    pub lookups: u64,
    pub blocked: u64,
    pub resolver_degraded: bool,
    pub plaintext: bool,
    pub lists: Vec<lists::ListInfo>,
    pub error: Option<String>,
}

impl Service {
    /// Loads the settings, the last snapshot and the log from `dir`.
    pub fn open(dir: &Path) -> std::io::Result<Arc<Service>> {
        std::fs::create_dir_all(dir)?;
        let service = Arc::new(Service {
            dir: dir.to_path_buf(),
            filter: Filter::new(),
            upstream: upstream::Upstream::new(paths::system_servers(dir)),
            log: log::LookupLog::open(&dir.join("log.jsonl")),
            lists: lists::Lists::new(dir),
            settings_stamp: Mutex::new(None),
            stop: AtomicBool::new(false),
            stop_hooks: Mutex::new(Vec::new()),
        });
        service.reload_settings();
        let _ = service.filter.matcher.swap_to_path(&service.lists.snapshot_path());
        Ok(service)
    }

    pub fn settings(&self) -> Settings {
        self.filter.settings()
    }

    /// Reads settings.json again if it changed. Returns whether it did.
    pub fn reload_settings(&self) -> bool {
        let path = paths::settings(&self.dir);
        let stamp = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        let mut last = self.settings_stamp.lock().unwrap_or_else(|e| e.into_inner());
        if stamp == *last && last.is_some() {
            return false;
        }
        *last = stamp;
        let settings = paths::load_settings(&self.dir);
        self.upstream.configure(&settings);
        self.filter.set_settings(settings);
        true
    }

    /// The answer to one DNS message from `app` ("" when unknown); None
    /// drops it.
    pub fn answer(&self, query: &[u8], app: &str) -> Option<Vec<u8>> {
        let settings = self.filter.settings_arc();
        let Ok(question) = dns::question(query) else {
            return self.upstream.resolve(&settings, query, None).map(|(r, _)| r);
        };
        let name = question.name;
        let clock = clock::now();
        let verdict = match self.filter.plan(query, &name, app, clock) {
            Plan::Answer { response, verdict, reason, log } => {
                if log {
                    self.log.add(&name, app, verdict, reason);
                }
                return (!response.is_empty()).then_some(response);
            }
            Plan::Forward { verdict, .. } => verdict,
        };
        let (response, split) = match self.upstream.resolve(&settings, query, Some(&name)) {
            Some(pair) => pair,
            None => (dns::servfail_response(query).ok()?, false),
        };
        let (response, reason) = self.filter.review(query, &name, app, verdict, response, split, clock);
        match reason {
            Some(reason) => self.log.add(&name, app, Verdict::BlockList, Some(reason)),
            None if settings.log_lookups => self.log.add(&name, app, verdict, None),
            None => self.log.count_pass(),
        }
        Some(response)
    }

    /// Reads settings.json again if it changed, and then downloads lists
    /// in the background if what they're built from changed. Returns
    /// whether the settings changed.
    pub fn apply_settings(self: &Arc<Self>) -> bool {
        let changed = self.reload_settings();
        if changed {
            self.sync_lists_in_background();
        }
        changed
    }

    fn sync_lists_in_background(self: &Arc<Self>) {
        let s = self.clone();
        std::thread::spawn(move || {
            if let Err(e) = s.sync_lists(false) {
                eprintln!("wdnsd: lists: {e}");
            }
        });
    }

    /// The network's DNS servers, for looking up the DNS server's address,
    /// the "System" choice and the fallback.
    pub fn set_system_servers(&self, servers: Vec<std::net::SocketAddr>) {
        self.upstream.set_system(servers);
    }

    /// Downloads lists that are due (all when `force`) and swaps in a new
    /// snapshot if anything it's built from changed.
    pub fn sync_lists(&self, force: bool) -> Result<bool, String> {
        let settings = self.settings();
        if !settings.enabled && !force {
            return Ok(false);
        }
        let built = self.lists.sync(&settings, force)?;
        // Always offer the snapshot on disk so an external `wdnsd update`
        // (which leaves inputs.json unchanged) is picked up by the daemon.
        match self.filter.matcher.swap_to_path(&self.lists.snapshot_path()) {
            wdns_core::snapshot::SwapOutcome::Rejected(e) if built => return Err(e.to_string()),
            _ => {}
        }
        Ok(built)
    }

    pub fn status(&self, running_since: u64) -> Status {
        let settings = self.settings();
        let snapshot = self.filter.matcher.current();
        let health = self.upstream.health();
        Status {
            running_since,
            updated: clock::now().now,
            enabled: settings.enabled,
            paused: self.filter.paused(clock::now()),
            generation: snapshot.as_ref().map_or(0, |s| s.generation),
            blocked_domains: snapshot.as_ref().map_or(0, |s| s.block_count() as u64),
            lookups: self.log.lookups(),
            blocked: self.log.blocked(),
            resolver_degraded: health.degraded,
            plaintext: health.route == wdns_core::policy::Route::Plaintext,
            lists: self.lists.infos(),
            error: self.lists.error(),
        }
    }

    pub fn on_stop(&self, hook: Box<dyn Fn() + Send + Sync>) {
        self.stop_hooks.lock().unwrap_or_else(|e| e.into_inner()).push(hook);
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        for hook in self.stop_hooks.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            hook();
        }
    }

    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Keeps settings, lists, encrypted recovery probes, the log and status.json
    /// current until `stop`. Set `write_status = false` on mobile (Android) to
    /// avoid periodic idle flash writes.
    pub fn run_background_with_options(self: &Arc<Self>, write_status: bool) {
        let since = clock::now().now;
        let s = self.clone();
        std::thread::spawn(move || {
            let mut tick = 0u64;
            let step = if write_status { 2u64 } else { 30u64 };
            let sync_every = 1800 / step;
            let probe_every = (30 / step).max(1);
            let save_every = if write_status { 5 } else { 2 };
            while !s.stopped() {
                if write_status {
                    if !s.apply_settings() && tick % sync_every == 0 {
                        s.sync_lists_in_background();
                    }
                } else if tick % sync_every == 0 {
                    s.sync_lists_in_background();
                }
                if tick % probe_every == 0 {
                    let cfg = s.filter.settings_arc();
                    s.upstream.probe_if_needed(&cfg);
                }
                if tick % save_every == 0 {
                    s.log.save();
                    if write_status {
                        let _ = paths::write_json(&paths::status(&s.dir), &s.status(since));
                    }
                }
                tick += 1;
                std::thread::sleep(Duration::from_secs(step));
            }
            s.log.save();
        });
    }

    /// Daemon background loop (writes status.json for `wdnsd status`).
    pub fn run_background(self: &Arc<Self>) {
        self.run_background_with_options(true);
    }
}
