//! window_covers with the morning after a midnight-crossing window taken
//! from the same day: the bug laws/schedule.test.mjs must refute.

/// Whether a weekly window covers `minute` of today. `today` and
/// `yesterday`: the window starts on those days. `start` and `end` are
/// minutes of the day; a window that ends at or before it starts runs past
/// midnight into the next day, and one that starts and ends at the same
/// minute covers the whole day.
pub fn window_covers(start: u16, end: u16, minute: u16, today: bool, yesterday: bool) -> bool {
    if start < end {
        today && start <= minute && minute < end
    } else if start == end {
        today
    } else {
        (today && minute >= start) || (yesterday && minute < end) || (today && minute < end)
    }
}

