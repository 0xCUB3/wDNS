//! Starting wDNS with the computer and pointing the computer's DNS at it.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::{install, uninstall};
#[cfg(windows)]
pub use windows::{install, service_main, uninstall};

#[cfg(not(windows))]
pub fn service_main() -> Result<(), String> {
    crate::foreground()
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn install(_: &std::path::Path) -> Result<(), String> {
    Err("install works on Linux and Windows. On a Mac, use the wDNS app.".into())
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn uninstall(_: &std::path::Path) -> Result<(), String> {
    install(std::path::Path::new(""))
}
