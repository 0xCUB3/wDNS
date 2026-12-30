//! wDNS for Android: the VPN interface's DNS packets go to wdns-daemon's
//! Service, the same filter and networking as Linux and Windows. Kotlin
//! hands over the interface, the network's DNS servers and settings
//! changes; it answers one question back: which app sent a lookup.

pub mod packet;

use jni::objects::{GlobalRef, JClass, JString, JValue};
use jni::sys::{jint, jlong, jstring};
use jni::{JNIEnv, JavaVM};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use wdns_daemon::{clock, edit, Service};

struct Native {
    service: Arc<Service>,
    since: u64,
    vm: JavaVM,
    /// app.wdns.android.Native, for asking which app sent a lookup.
    class: GlobalRef,
    /// The running interface loop's stop flag.
    tunnel: Mutex<Option<Arc<AtomicBool>>>,
}

static NATIVE: OnceLock<Native> = OnceLock::new();

const WORKERS: usize = 16;

/// Reads queries from the VPN interface until `stop`, answering each on a
/// worker thread. The interface is closed once every worker is done, so a
/// late answer never goes to a reused descriptor.
fn serve(fd: OwnedFd, service: Arc<Service>, stop: Arc<AtomicBool>, app_for: fn(&packet::Query) -> String) {
    let fd = Arc::new(fd);
    let (jobs, queue) = mpsc::sync_channel::<(Vec<u8>, Instant)>(256);
    let queue = Arc::new(Mutex::new(queue));
    let workers: Vec<_> = (0..WORKERS)
        .map(|_| {
            let (queue, service, fd) = (queue.clone(), service.clone(), fd.clone());
            std::thread::spawn(move || {
                // Attach once with an AttachGuard so ART cleanly detaches when
                // the VPN stops and workers exit (never attach_current_thread_permanently).
                let _guard = NATIVE.get().and_then(|n| n.vm.attach_current_thread().ok());
                loop {
                    let job = queue.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    let Ok((bytes, queued)) = job else { return };
                    if queued.elapsed() > Duration::from_secs(2) {
                        continue;
                    }
                    let Some(query) = packet::parse(&bytes) else {
                        if let Some(rst) = packet::tcp_rst(&bytes) {
                            unsafe { libc::write(fd.as_raw_fd(), rst.as_ptr().cast(), rst.len()) };
                        }
                        continue;
                    };
                    let app = app_for(&query);
                    if let Some(answer) = service.answer(query.dns, &app) {
                        let (edns_max, _) = wdns_core::dns::edns_info(query.dns);
                        let trimmed = wdns_core::dns::truncate_udp(
                            query.dns,
                            answer,
                            edns_max.min(packet::MAX_UDP_DNS),
                        );
                        let out = packet::reply(&query, &trimmed);
                        // SAFETY: the descriptor stays open while a worker holds it.
                        unsafe { libc::write(fd.as_raw_fd(), out.as_ptr().cast(), out.len()) };
                    }
                }
            })
        })
        .collect();
    let mut buf = [0u8; 8192];
    while !stop.load(Ordering::SeqCst) {
        let mut poll = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        let ready = unsafe { libc::poll(&mut poll, 1, 500) };
        if ready < 0 || poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            break;
        }
        if ready == 0 {
            continue;
        }
        // SAFETY: reads at most buf.len() bytes into buf.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            let _ = jobs.try_send((buf[..n as usize].to_vec(), Instant::now()));
        }
    }
    drop(jobs);
    for w in workers {
        let _ = w.join();
    }
}

/// The app that sent `query`: its package name from Kotlin, or "".
fn app_for(query: &packet::Query) -> String {
    let Some(native) = NATIVE.get() else { return String::new() };
    let Ok(mut env) = native.vm.get_env() else { return String::new() };
    let result = (|| -> jni::errors::Result<String> {
        let octets = |ip: IpAddr| match ip {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        let src = env.byte_array_from_slice(&octets(query.src))?;
        let dst = env.byte_array_from_slice(&octets(query.dst))?;
        let class: &JClass = native.class.as_obj().into();
        let name = env
            .call_static_method(
                class,
                "appFor",
                "([BI[BI)Ljava/lang/String;",
                &[JValue::Object(&src), JValue::Int(query.sport.into()), JValue::Object(&dst), JValue::Int(query.dport.into())],
            )?
            .l()?;
        let name = if name.is_null() { String::new() } else { env.get_string(&JString::from(name))?.into() };
        env.delete_local_ref(src)?;
        env.delete_local_ref(dst)?;
        Ok(name)
    })();
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result.unwrap_or_default()
}

fn native() -> Option<&'static Native> {
    NATIVE.get()
}

fn string(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(Into::into).unwrap_or_default()
}

fn jstr(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// Runs `f`, turning a panic into an empty string for Kotlin.
fn guarded(env: &mut JNIEnv, f: impl FnOnce(&mut JNIEnv) -> String) -> jstring {
    let text = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(env))).unwrap_or_default();
    jstr(env, &text)
}

/// Opens the service in `dir` and starts keeping lists and settings
/// current. Returns an error, or "".
#[no_mangle]
pub extern "system" fn Java_app_wdns_android_Native_open(mut env: JNIEnv, class: JClass, dir: JString) -> jstring {
    let dir = string(&mut env, &dir);
    guarded(&mut env, |env| {
        if NATIVE.get().is_some() {
            return String::new();
        }
        let (Ok(vm), Ok(class)) = (env.get_java_vm(), env.new_global_ref(&class)) else {
            return "no Java VM".into();
        };
        match Service::open(std::path::Path::new(&dir)) {
            Ok(service) => {
                // Skip status.json & 2s polling on Android to cut idle wakeups & flash wear.
                service.run_background_with_options(false);
                let _ = NATIVE.set(Native { service, since: clock::now().now, vm, class, tunnel: Mutex::new(None) });
                String::new()
            }
            Err(e) => e.to_string(),
        }
    })
}

/// Starts answering the VPN interface `fd` (detached: this side closes
/// it), stopping a loop that ran before.
#[no_mangle]
pub extern "system" fn Java_app_wdns_android_Native_start(_env: JNIEnv, _class: JClass, fd: jint) {
    let Some(native) = native() else { return };
    // SAFETY: Kotlin detached the descriptor and hands it over.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let stop = Arc::new(AtomicBool::new(false));
    if let Some(old) = native.tunnel.lock().unwrap_or_else(|e| e.into_inner()).replace(stop.clone()) {
        old.store(true, Ordering::SeqCst);
    }
    let service = native.service.clone();
    std::thread::spawn(move || serve(fd, service, stop, app_for));
}

#[no_mangle]
pub extern "system" fn Java_app_wdns_android_Native_stop(_env: JNIEnv, _class: JClass) {
    if let Some(stop) = native().and_then(|n| n.tunnel.lock().unwrap_or_else(|e| e.into_inner()).take()) {
        stop.store(true, Ordering::SeqCst);
    }
}

/// The network's DNS servers, comma separated.
#[no_mangle]
pub extern "system" fn Java_app_wdns_android_Native_setSystemDns(mut env: JNIEnv, _class: JClass, servers: JString) {
    let servers = string(&mut env, &servers);
    let parsed: Vec<SocketAddr> = servers.split(',').filter_map(|s| wdns_daemon::paths::parse_server(s, 53)).collect();
    if let Some(n) = native() {
        if !parsed.is_empty() {
            n.service.set_system_servers(parsed);
        }
    }
}

/// Everything the screens show, as JSON: the settings (the shape every
/// app writes), the status, the modes that are on now and how many
/// lookups were blocked today.
#[no_mangle]
pub extern "system" fn Java_app_wdns_android_Native_state(mut env: JNIEnv, _class: JClass) -> jstring {
    guarded(&mut env, |_| {
        let Some(n) = native() else { return String::new() };
        let settings = wdns_daemon::paths::load_settings(&n.service.dir);
        let clock = clock::now();
        let modes_on: Vec<&str> =
            settings.modes.iter().filter(|m| wdns_core::filter::mode_on(m, clock)).map(|m| m.id.as_str()).collect();
        let blocked_today = n.service.log.blocked_today();
        serde_json::json!({
            "settings": settings,
            "status": n.service.status(n.since),
            "modesOn": modes_on,
            "blockedToday": blocked_today,
        })
        .to_string()
    })
}

/// The latest `count` lookups in the log as JSON, oldest first.
#[no_mangle]
pub extern "system" fn Java_app_wdns_android_Native_recent(mut env: JNIEnv, _class: JClass, count: jint) -> jstring {
    guarded(&mut env, |_| {
        native().map(|n| serde_json::to_string(&n.service.log.recent(count.max(0) as usize)).unwrap_or_default()).unwrap_or_default()
    })
}

/// Downloads every selected list now. Returns an error, or "".
#[no_mangle]
pub extern "system" fn Java_app_wdns_android_Native_updateLists(mut env: JNIEnv, _class: JClass) -> jstring {
    guarded(&mut env, |_| match native().map(|n| n.service.sync_lists(true)) {
        Some(Err(e)) => e,
        _ => String::new(),
    })
}

/// One settings change (see `apply`). Returns an error, or "".
#[no_mangle]
pub extern "system" fn Java_app_wdns_android_Native_edit(
    mut env: JNIEnv,
    _class: JClass,
    op: JString,
    arg: JString,
    number: jlong,
) -> jstring {
    let (op, arg) = (string(&mut env, &op), string(&mut env, &arg));
    guarded(&mut env, |_| {
        let Some(n) = native() else { return "not open".into() };
        match apply(&n.service.dir, &op, &arg, number.max(0) as u64) {
            Ok(()) => {
                n.service.apply_settings();
                String::new()
            }
            Err(e) => e,
        }
    })
}

/// The settings changes the app makes, by name, with wdns-daemon's edit.
fn apply(dir: &std::path::Path, op: &str, arg: &str, number: u64) -> Result<(), String> {
    match op {
        "enabled" => edit::set_enabled(dir, number != 0),
        "pause" => edit::pause(dir, number),
        "resume" => edit::resume(dir),
        "block" => edit::block(dir, arg),
        "allow" => edit::allow(dir, arg),
        "unblock" => edit::unblock(dir, arg),
        "allowFor" => edit::allow_for(dir, arg, number),
        "endAllowFor" => edit::end_allow_for(dir, arg),
        "resolver" => edit::set_resolver(dir, arg),
        "logLookups" => edit::set_log_lookups(dir, number != 0),
        "addMode" => {
            let (name, domains) = arg.split_once('\n').unwrap_or((arg, ""));
            edit::add_mode(dir, name, &domains.split_whitespace().collect::<Vec<_>>())
        }
        "removeMode" => edit::remove_mode(dir, arg),
        // number: minutes, 0 for until turned off.
        "modeOn" => edit::turn_mode(dir, arg, Some(number * 60)),
        "modeOff" => edit::turn_mode(dir, arg, None),
        "addList" => edit::add_list(dir, arg).map(|_| Default::default()),
        "removeList" => edit::remove_list(dir, arg),
        _ => Err(format!("unknown change {op}")),
    }
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    /// A query for a domain a rule blocks goes in one end of a socket pair
    /// standing in for the VPN interface, and the blocked answer comes out
    /// with the app it came from in the log.
    #[test]
    fn answers_a_blocked_lookup_through_the_interface() {
        let dir = tempfile::tempdir().unwrap();
        apply(dir.path(), "removeList", "hagezi-pro", 0).unwrap();
        apply(dir.path(), "block", "example.org", 0).unwrap();
        let service = Service::open(dir.path()).unwrap();
        // Rules are matched from the snapshot, built here from no lists.
        assert_eq!(service.sync_lists(true), Ok(true));
        let (ours, theirs) = UnixDatagram::pair().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let fd = OwnedFd::from(theirs);
        let (s, st) = (service.clone(), stop.clone());
        let loop_ = std::thread::spawn(move || serve(fd, s, st, |_| "com.example.app".into()));

        let query = wdns_core::dns::query(0x1a2b, "ads.example.org", wdns_core::dns::TYPE_A);
        let q = packet::Query {
            src: "10.111.222.1".parse().unwrap(),
            dst: "10.111.222.3".parse().unwrap(),
            sport: 40000,
            dport: 53,
            dns: &query,
        };
        // A query packet is a reply's shape with the ports swapped back.
        let mut bytes = packet::reply(&packet::Query { src: q.dst, dst: q.src, sport: 40000, dport: 53, dns: &query }, &query);
        bytes.swap(20, 22);
        bytes.swap(21, 23);
        assert_eq!(packet::parse(&bytes).unwrap(), q);
        ours.send(&bytes).unwrap();

        let mut buf = vec![0u8; 65_535];
        ours.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let n = ours.recv(&mut buf).unwrap();
        let mut back = buf[..n].to_vec();
        back.swap(20, 22);
        back.swap(21, 23);
        let r = packet::parse(&back).unwrap();
        assert_eq!((r.src, r.dst), (q.dst, q.src));
        let answer = wdns_core::dns::answers(r.dns).unwrap();
        assert!(!answer.addresses.is_empty() && answer.addresses.iter().all(|a| a.is_unspecified()), "blocked: {:?}", answer.addresses);
        let logged = service.log.recent(1);
        assert_eq!((logged[0].name.as_str(), logged[0].app.as_str()), ("ads.example.org", "com.example.app"));
        assert!(logged[0].blocked());

        stop.store(true, Ordering::SeqCst);
        loop_.join().unwrap();
    }
}
