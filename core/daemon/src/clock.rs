//! Now, with the local weekday and minute that schedules use.

use chrono::{Datelike, Local, Timelike};
use wdns_core::filter::Clock;

pub fn now() -> Clock {
    let t = Local::now();
    Clock {
        now: t.timestamp().max(0) as u64,
        weekday: t.weekday().num_days_from_sunday() as u8,
        minute: (t.hour() * 60 + t.minute()) as u16,
    }
}
