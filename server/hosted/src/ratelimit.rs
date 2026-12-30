//! Per-client token buckets for the DNS and HTTP front ends.

use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering::{Acquire, Relaxed, Release}};
use std::time::Instant;

struct Bucket {
    tokens: f64,
    last: Instant,
}

pub struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    max_keys: usize,
    evicting: AtomicBool,
    buckets: DashMap<IpAddr, Bucket>,
}

impl RateLimiter {
    pub fn new(rate_per_sec: f64, burst: f64, max_keys: usize) -> Self {
        Self {
            rate_per_sec,
            burst,
            max_keys: max_keys.max(1),
            evicting: AtomicBool::new(false),
            buckets: DashMap::new(),
        }
    }

    /// Takes one token for `key`. False when its bucket is empty.
    pub fn allow(&self, key: IpAddr) -> bool {
        let now = Instant::now();
        if let Some(mut bucket) = self.buckets.get_mut(&key) {
            return self.take(&mut bucket, now);
        }
        // Evict before taking the entry: the sweep locks the same shards.
        if self.buckets.len() >= self.max_keys {
            self.evict(now);
        }
        let mut bucket = self.buckets.entry(key).or_insert(Bucket { tokens: self.burst, last: now });
        self.take(&mut bucket, now)
    }

    fn take(&self, bucket: &mut Bucket, now: Instant) -> bool {
        let refilled = self.refilled(bucket, now);
        bucket.last = now;
        let allowed = refilled >= 1.0;
        bucket.tokens = if allowed { refilled - 1.0 } else { refilled };
        allowed
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    fn refilled(&self, bucket: &Bucket, now: Instant) -> f64 {
        let earned = now.saturating_duration_since(bucket.last).as_secs_f64() * self.rate_per_sec;
        (bucket.tokens + earned).min(self.burst)
    }

    /// Drops buckets that have refilled to the burst, since a new key looks
    /// the same. If the map is still full, evicts down to 3/4 of the limit so
    /// the sweep runs rarely. Only one thread sweeps at a time so concurrent
    /// spoofed-IP traffic cannot trigger overlapping full-map scans.
    fn evict(&self, now: Instant) {
        struct ResetGuard<'a>(&'a AtomicBool);
        impl Drop for ResetGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Release);
            }
        }
        if self.evicting.compare_exchange(false, true, Acquire, Relaxed).is_err() {
            return;
        }
        let _guard = ResetGuard(&self.evicting);
        if self.buckets.len() < self.max_keys {
            return;
        }
        self.buckets.retain(|_, b| self.refilled(b, now) < self.burst);
        if self.buckets.len() >= self.max_keys {
            let excess = self.buckets.len() - self.max_keys * 3 / 4;
            let victims: Vec<IpAddr> = self.buckets.iter().take(excess).map(|e| *e.key()).collect();
            for ip in victims {
                self.buckets.remove(&ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn burst_then_refuse_per_key() {
        let rl = RateLimiter::new(0.0, 3.0, 100);
        let a = ip("192.0.2.1");
        assert!(rl.allow(a) && rl.allow(a) && rl.allow(a));
        assert!(!rl.allow(a));
        assert!(!rl.allow(a), "a refused call must not refill the bucket");
        assert!(rl.allow(ip("192.0.2.2")), "other keys have their own bucket");
    }

    #[test]
    fn refills_at_the_configured_rate() {
        let rl = RateLimiter::new(1000.0, 1.0, 100);
        let a = ip("2001:db8::1");
        assert!(rl.allow(a));
        assert!(!rl.allow(a));
        std::thread::sleep(Duration::from_millis(10));
        assert!(rl.allow(a), "10ms at 1000/s refills a token");
    }

    #[test]
    fn stays_within_max_keys() {
        let rl = RateLimiter::new(0.0, 1.0, 8);
        for i in 0..100u8 {
            rl.allow(IpAddr::from([10, 0, 0, i]));
            assert!(rl.len() <= 8, "len {} after {i}", rl.len());
        }
    }

    #[test]
    fn idle_keys_are_dropped_first() {
        let rl = RateLimiter::new(1_000_000.0, 1.0, 4);
        for i in 0..4u8 {
            rl.allow(IpAddr::from([10, 0, 1, i]));
        }
        std::thread::sleep(Duration::from_millis(1));
        // Every existing bucket has refilled, so the sweep drops them all.
        rl.allow(ip("10.0.2.1"));
        assert_eq!(rl.len(), 1);
    }
}
