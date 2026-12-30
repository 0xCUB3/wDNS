//! The lookup log: the latest blocks (and passes, when the user turned
//! that on), in memory and saved as JSON lines, and counts since start.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use wdns_core::policy::Verdict;

const KEEP: usize = 2000;

/// The same fields as the Mac app's LookupEvent.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct LookupEvent {
    #[serde(default)]
    pub seq: u64,
    pub time: f64,
    pub name: String,
    pub app: String,
    pub verdict: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl LookupEvent {
    pub fn blocked(&self) -> bool {
        self.verdict >= 16
    }
}

pub struct LookupLog {
    path: PathBuf,
    events: Mutex<VecDeque<LookupEvent>>,
    next_seq: AtomicU64,
    lookups: AtomicU64,
    blocked: AtomicU64,
    blocked_day: AtomicU64,
    blocked_today: AtomicU64,
    dirty: AtomicBool,
}

fn current_day() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400)
}

impl LookupLog {
    pub fn open(path: &Path) -> LookupLog {
        let mut seq = 1u64;
        let today = current_day();
        let mut today_blocked = 0u64;
        let mut events: VecDeque<LookupEvent> = std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<LookupEvent>(l).ok())
            .map(|mut e| {
                if e.seq == 0 {
                    e.seq = seq;
                }
                seq = seq.max(e.seq + 1);
                if e.blocked() && (e.time as u64) / 86_400 == today {
                    today_blocked += 1;
                }
                e
            })
            .collect();
        while events.len() > KEEP {
            events.pop_front();
        }
        LookupLog {
            path: path.to_path_buf(),
            events: Mutex::new(events),
            next_seq: AtomicU64::new(seq),
            lookups: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            blocked_day: AtomicU64::new(today),
            blocked_today: AtomicU64::new(today_blocked),
            dirty: AtomicBool::new(false),
        }
    }

    pub fn add(&self, name: &str, app: &str, verdict: Verdict, reason: Option<String>) {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());
        if verdict.is_block() {
            self.blocked.fetch_add(1, Ordering::Relaxed);
            let day = (now_secs as u64) / 86_400;
            if self.blocked_day.swap(day, Ordering::Relaxed) != day {
                self.blocked_today.store(1, Ordering::Relaxed);
            } else {
                self.blocked_today.fetch_add(1, Ordering::Relaxed);
            }
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let mut events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        events.push_back(LookupEvent { seq, time: now_secs, name: name.into(), app: app.into(), verdict: verdict as u32, reason });
        while events.len() > KEEP {
            events.pop_front();
        }
        self.dirty.store(true, Ordering::Release);
    }

    pub fn blocked_today(&self) -> u64 {
        let day = current_day();
        if self.blocked_day.load(Ordering::Relaxed) != day {
            return 0;
        }
        self.blocked_today.load(Ordering::Relaxed)
    }

    /// A pass that isn't logged still counts as a lookup.
    pub fn count_pass(&self) {
        self.lookups.fetch_add(1, Ordering::Relaxed);
    }

    pub fn lookups(&self) -> u64 {
        self.lookups.load(Ordering::Relaxed)
    }

    pub fn blocked(&self) -> u64 {
        self.blocked.load(Ordering::Relaxed)
    }

    pub fn recent(&self, count: usize) -> Vec<LookupEvent> {
        let events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        events.iter().rev().take(count).rev().cloned().collect()
    }

    pub fn save(&self) {
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return;
        }
        let text: String = self
            .recent(KEEP)
            .iter()
            .filter_map(|e| serde_json::to_string(e).ok())
            .map(|l| l + "\n")
            .collect();
        let tmp = self.path.with_extension("tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(tmp, &self.path);
        }
    }

    /// The saved log, for the command line.
    pub fn read(path: &Path) -> Vec<LookupEvent> {
        LookupLog::open(path).recent(KEEP)
    }
}
