//! Core modules of the hosted wDNS resolver (`wdns-hosted`): configuration,
//! profile storage, response cache, upstream DoT/UDP, mobileconfig generation
//! and rate limiting. The listeners and HTTP portal build on these.

pub mod cache;
pub mod cluster;
pub mod config;
pub mod custom_lists;
pub mod dns_server;
pub mod engine;
pub mod http;
pub mod mobileconfig;
pub mod ratelimit;
pub mod store;
pub mod upstream;

use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Locks a mutex, recovering the data if another thread panicked while holding it.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Acquires a shared read lock, recovering the data if poisoned.
pub(crate) fn read_lock<T>(m: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    m.read().unwrap_or_else(PoisonError::into_inner)
}

/// Acquires an exclusive write lock, recovering the data if poisoned.
pub(crate) fn write_lock<T>(m: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    m.write().unwrap_or_else(PoisonError::into_inner)
}
