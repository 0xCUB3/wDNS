//! C ABI of wdns-core for Swift. See include/wdns.h.
//! Every entry point catches panics and reports failure as NULL, 0 or a
//! negative value; the message is available from `wdns_last_error` on the
//! calling thread. Matchers and health handles are safe to share between
//! threads.

use wdns_core::build::{build, BuildRequest};
use wdns_core::grammar::{convert_rule, parse_list_into};
use wdns_core::policy::{self, Health, HealthEvent, Verdict};
use wdns_core::filter::{Clock, Filter, Plan};
use wdns_core::settings::Settings;
use wdns_core::snapshot::SwapOutcome;
use wdns_core::verify::{verify, verify_fixed, VerifyInput};
use wdns_core::{dns, domain, guard as protect, tls};
use wdns_core::policy::ModeState;
use serde::Deserialize;
use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::Mutex;

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

fn set_error(msg: &str) {
    LAST_ERROR.with(|e| {
        let mut slot = e.borrow_mut();
        if msg.is_empty() && slot.as_bytes().is_empty() {
            return;
        }
        let clean: String = msg.chars().filter(|&c| c != '\0').collect();
        *slot = CString::new(clean).expect("no NUL");
    });
}

/// # Safety
/// If len > 0, p must be non-null and valid for len bytes.
unsafe fn bytes_slice<'a>(p: *const u8, len: usize, what: &str) -> Result<&'a [u8], String> {
    if len == 0 {
        Ok(&[])
    } else if p.is_null() {
        Err(format!("{what} is NULL"))
    } else {
        Ok(std::slice::from_raw_parts(p, len))
    }
}

fn guard<T>(failed: T, f: impl FnOnce() -> Result<T, String>) -> T {
    set_error("");
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(value)) => value,
        Ok(Err(msg)) => {
            set_error(&msg);
            failed
        }
        Err(_) => {
            set_error("wdns: internal panic");
            failed
        }
    }
}

/// # Safety
/// `p` must be NULL or a valid NUL-terminated string.
unsafe fn cstr<'a>(p: *const c_char, what: &str) -> Result<&'a str, String> {
    if p.is_null() {
        return Err(format!("{what} is NULL"));
    }
    CStr::from_ptr(p).to_str().map_err(|_| format!("{what} is not UTF-8"))
}

fn to_c(s: String) -> Result<*mut c_char, String> {
    CString::new(s).map(CString::into_raw).map_err(|_| "output contains NUL".to_string())
}

#[no_mangle]
pub extern "C" fn wdns_last_error() -> *const c_char {
    LAST_ERROR.with(|e| e.borrow().as_ptr())
}

/// # Safety
/// `s` must be NULL or a string returned by a wdns function.
#[no_mangle]
pub unsafe extern "C" fn wdns_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

#[no_mangle]
pub extern "C" fn wdns_snapshot_format() -> u32 {
    wdns_core::snapshot::FORMAT
}

// MARK: - Lists and snapshots

/// # Safety
/// `request_json` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn wdns_build(request_json: *const c_char) -> *mut c_char {
    guard(ptr::null_mut(), || {
        let request: BuildRequest =
            serde_json::from_str(cstr(request_json, "request_json")?).map_err(|e| e.to_string())?;
        let report = build(&request)?;
        to_c(serde_json::to_string(&report).map_err(|e| e.to_string())?)
    })
}

/// Counts per accept, ignore and reject reason for one list file.
///
/// # Safety
/// `path` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn wdns_list_report(path: *const c_char) -> *mut c_char {
    guard(ptr::null_mut(), || {
        let path = cstr(path, "path")?;
        let bytes = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        let report = parse_list_into(&String::from_utf8_lossy(&bytes), |_| {});
        to_c(serde_json::to_string(&report).map_err(|e| e.to_string())?)
    })
}

#[derive(Deserialize)]
struct ExplainRequest {
    name: String,
    /// (list id, file path)
    lists: Vec<(String, String)>,
}

/// Which lists block or allow a name, and by which entry: JSON
/// `[{"id", "block", "allow"}]`. Unreadable files are skipped.
///
/// # Safety
/// `request_json` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn wdns_explain(request_json: *const c_char) -> *mut c_char {
    guard(ptr::null_mut(), || {
        let request: ExplainRequest =
            serde_json::from_str(cstr(request_json, "request_json")?).map_err(|e| e.to_string())?;
        let name = wdns_core::domain::normalize(&request.name).map_err(|e| format!("{e:?}"))?;
        let texts: Vec<(String, String)> = request
            .lists
            .into_iter()
            .filter_map(|(id, path)| std::fs::read(&path).ok().map(|b| (id, String::from_utf8_lossy(&b).into_owned())))
            .collect();
        let result = wdns_core::set::explain(&name, texts.iter().map(|(i, t)| (i.as_str(), t.as_str())));
        to_c(serde_json::to_string(&result).map_err(|e| e.to_string())?)
    })
}

/// Normalizes a user-typed domain. Returns NULL with an error for names DNS can't match.
///
/// # Safety
/// `name` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn wdns_normalize_domain(name: *const c_char) -> *mut c_char {
    guard(ptr::null_mut(), || {
        let name = cstr(name, "name")?;
        to_c(domain::normalize(name.trim()).map_err(|e| format!("{e:?}"))?)
    })
}

/// Normalizes a user-typed domain or `host/path` prefix (up to 4 path segments)
/// for Apple's URL filter. Returns NULL for invalid inputs.
///
/// # Safety
/// `entry` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn wdns_normalize_url_key(entry: *const c_char) -> *mut c_char {
    guard(ptr::null_mut(), || {
        let entry = cstr(entry, "entry")?;
        to_c(domain::normalize_url_key(entry).map_err(|e| format!("{e:?}"))?)
    })
}

/// One adblock rule as a domain, or with `paths` also `host/path`; an
/// exception keeps its `@@`. Returns NULL for a rule that can't be kept as
/// written.
///
/// # Safety
/// `rule` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn wdns_convert_rule(rule: *const c_char, paths: bool) -> *mut c_char {
    guard(ptr::null_mut(), || {
        let (allow, key) = convert_rule(cstr(rule, "rule")?, paths).ok_or("not a rule wDNS can keep")?;
        to_c(if allow { format!("@@{key}") } else { key })
    })
}

pub struct WdnsMatcher(Filter);

#[no_mangle]
pub extern "C" fn wdns_matcher_new() -> *mut WdnsMatcher {
    Box::into_raw(Box::new(WdnsMatcher(Filter::new())))
}

/// # Safety
/// `m` must be NULL or from `wdns_matcher_new`, with no call on it running.
#[no_mangle]
pub unsafe extern "C" fn wdns_matcher_free(m: *mut WdnsMatcher) {
    if !m.is_null() {
        drop(Box::from_raw(m));
    }
}

/// Maps the snapshot at `path` and swaps it in if it is valid and newer.
/// Returns 1 when swapped, 0 when valid but not newer, -1 when rejected
/// (see `wdns_last_error`).
///
/// # Safety
/// `m` must be from `wdns_matcher_new`; `path` a valid C string.
#[no_mangle]
pub unsafe extern "C" fn wdns_matcher_swap(m: *const WdnsMatcher, path: *const c_char) -> i32 {
    guard(-1, || {
        let m = m.as_ref().ok_or("matcher is NULL")?;
        match m.0.matcher.swap_to_path(std::path::Path::new(cstr(path, "path")?)) {
            SwapOutcome::Swapped { .. } => Ok(1),
            SwapOutcome::Stale { active, candidate } => {
                set_error(&format!("snapshot {candidate} is not newer than {active}"));
                Ok(0)
            }
            SwapOutcome::Rejected(e) => Err(e.to_string()),
        }
    })
}

/// The active snapshot's generation, or 0 when none is loaded.
///
/// # Safety
/// `m` must be NULL or from `wdns_matcher_new`.
#[no_mangle]
pub unsafe extern "C" fn wdns_matcher_generation(m: *const WdnsMatcher) -> u64 {
    guard(0, || Ok(m.as_ref().and_then(|m| m.0.matcher.current()).map_or(0, |s| s.generation)))
}

/// Blocked list entries in the active snapshot.
///
/// # Safety
/// `m` must be NULL or from `wdns_matcher_new`.
#[no_mangle]
pub unsafe extern "C" fn wdns_matcher_block_count(m: *const WdnsMatcher) -> u64 {
    guard(0, || Ok(m.as_ref().and_then(|m| m.0.matcher.current()).map_or(0, |s| s.block_count() as u64)))
}

/// A `policy::Verdict` code for `qname` asked by `app` (may be NULL or "").
/// With no snapshot loaded, nothing is on a list and the verdict is a pass.
///
/// # Safety
/// `m` must be from `wdns_matcher_new`; `qname` a valid C string; `app` NULL or a valid C string.
#[no_mangle]
pub unsafe extern "C" fn wdns_matcher_lookup(
    m: *const WdnsMatcher,
    qname: *const c_char,
    app: *const c_char,
    enabled: bool,
    paused: bool,
) -> u32 {
    guard(policy::Verdict::PassDefault as u32, || {
        let m = m.as_ref().ok_or("matcher is NULL")?;
        let qname = cstr(qname, "qname")?;
        let app = if app.is_null() { "" } else { cstr(app, "app")? };
        let verdict = match m.0.matcher.current() {
            Some(snapshot) => snapshot.lookup(qname, app, enabled, paused),
            None => policy::decide(policy::Signals { enabled, paused, ..Default::default() }),
        };
        Ok(verdict as u32)
    })
}

#[no_mangle]
pub extern "C" fn wdns_verdict_is_block(verdict: u32) -> bool {
    verdict >= 16
}

// MARK: - Filter: one DNS question, start to finish (filter.rs)

/// Settings as the app writes them (Settings.swift's JSON). Returns false
/// when the JSON can't be read; the previous settings stay.
///
/// # Safety
/// `m` must be from `wdns_matcher_new`; `json` a valid C string.
#[no_mangle]
pub unsafe extern "C" fn wdns_matcher_settings(m: *const WdnsMatcher, json: *const c_char) -> bool {
    guard(false, || {
        let m = m.as_ref().ok_or("matcher is NULL")?;
        m.0.set_settings(Settings::from_json(cstr(json, "settings")?)?);
        Ok(true)
    })
}

#[repr(C)]
pub struct WdnsClock {
    pub now: u64,
    /// 0 Sunday … 6 Saturday, local time.
    pub weekday: u8,
    /// Minute of the local day.
    pub minute: u16,
}

impl From<&WdnsClock> for Clock {
    fn from(c: &WdnsClock) -> Clock {
        Clock { now: c.now, weekday: c.weekday, minute: c.minute }
    }
}

/// What `wdns_matcher_plan` and `wdns_matcher_review` decided.
#[repr(C)]
pub struct WdnsPlan {
    pub verdict: u32,
    /// Answer with the bytes written to `out`; otherwise forward the question.
    pub answer: bool,
    /// Record it in the lookup log.
    pub log: bool,
    /// Why, when not plain lists ("mode:Work", "bypass:doh", "cname:x",
    /// "rebinding"), NUL-terminated and cut to fit; empty otherwise.
    pub reason: [c_char; 320],
}

fn write_reason(plan: &mut WdnsPlan, reason: Option<&str>) {
    let mut text = reason.unwrap_or("");
    let max = plan.reason.len() - 1;
    if text.len() > max {
        let mut cut = max;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text = &text[..cut];
    }
    for (i, b) in text.bytes().enumerate() {
        plan.reason[i] = b as c_char;
    }
    plan.reason[text.len()] = 0;
}

unsafe fn opt_str<'a>(p: *const c_char, what: &str) -> Result<&'a str, String> {
    if p.is_null() { Ok("") } else { cstr(p, what) }
}

/// Plans the answer to `query`, whose question is `name`, from `app` (NULL
/// or ""). Returns the answer's length in `out` when `plan.answer`, else 0.
///
/// # Safety
/// `m` from `wdns_matcher_new`; `query` `len` bytes; `name` a C string; `app`
/// NULL or a C string; `clock`, `plan` valid; `out` `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn wdns_matcher_plan(
    m: *const WdnsMatcher,
    query: *const u8,
    len: usize,
    name: *const c_char,
    app: *const c_char,
    clock: *const WdnsClock,
    plan: *mut WdnsPlan,
    out: *mut u8,
    cap: usize,
) -> usize {
    guard(0, || {
        let m = m.as_ref().ok_or("matcher is NULL")?;
        let (clock, plan) = (clock.as_ref().ok_or("clock is NULL")?, plan.as_mut().ok_or("plan is NULL")?);
        let query = bytes_slice(query, len, "query")?;
        match m.0.plan(query, cstr(name, "name")?, opt_str(app, "app")?, clock.into()) {
            Plan::Answer { response, verdict, reason, log } => {
                *plan = WdnsPlan { verdict: verdict as u32, answer: true, log, reason: [0; 320] };
                write_reason(plan, reason.as_deref());
                copy_out(&response, out, cap)
            }
            Plan::Forward { verdict, log } => {
                *plan = WdnsPlan { verdict: verdict as u32, answer: false, log, reason: [0; 320] };
                Ok(0)
            }
        }
    })
}

/// Looks again at the upstream's `response` to a forwarded question: writes
/// the answer to give into `out` and returns its length (0 on failure).
/// `plan.verdict` is the forwarded verdict on entry; on return `plan.answer`
/// is true and `plan.reason` set when it is blocked after all.
///
/// # Safety
/// As `wdns_matcher_plan`; `response` `response_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn wdns_matcher_review(
    m: *const WdnsMatcher,
    query: *const u8,
    len: usize,
    name: *const c_char,
    app: *const c_char,
    response: *const u8,
    response_len: usize,
    split: bool,
    clock: *const WdnsClock,
    plan: *mut WdnsPlan,
    out: *mut u8,
    cap: usize,
) -> usize {
    guard(0, || {
        let m = m.as_ref().ok_or("matcher is NULL")?;
        let (clock, plan) = (clock.as_ref().ok_or("clock is NULL")?, plan.as_mut().ok_or("plan is NULL")?);
        let verdict = Verdict::from_code(plan.verdict).ok_or("unknown verdict")?;
        let (answer, reason) = m.0.review(
            bytes_slice(query, len, "query")?,
            cstr(name, "name")?,
            opt_str(app, "app")?,
            verdict,
            bytes_slice(response, response_len, "response")?.to_vec(),
            split,
            clock.into(),
        );
        plan.answer = reason.is_some();
        if reason.is_some() {
            plan.verdict = Verdict::BlockList as u32;
            plan.log = true;
        }
        write_reason(plan, reason.as_deref());
        copy_out(&answer, out, cap)
    })
}

/// The verdict for a connection to `name` (its TLS server name), with modes
/// and allows for a while; `reason` gets "mode:<name>" when a mode decided.
///
/// # Safety
/// As `wdns_matcher_plan`.
#[no_mangle]
pub unsafe extern "C" fn wdns_matcher_check(
    m: *const WdnsMatcher,
    name: *const c_char,
    app: *const c_char,
    clock: *const WdnsClock,
    plan: *mut WdnsPlan,
) -> u32 {
    guard(Verdict::PassDefault as u32, || {
        let m = m.as_ref().ok_or("matcher is NULL")?;
        let (clock, plan) = (clock.as_ref().ok_or("clock is NULL")?, plan.as_mut().ok_or("plan is NULL")?);
        let (verdict, reason) = m.0.check(cstr(name, "name")?, opt_str(app, "app")?, clock.into());
        *plan = WdnsPlan { verdict: verdict as u32, answer: false, log: verdict.is_block(), reason: [0; 320] };
        write_reason(plan, reason.as_deref());
        Ok(verdict as u32)
    })
}

/// Paused by hand or off on this network, under the current settings.
///
/// # Safety
/// `m` from `wdns_matcher_new`; `clock` valid.
#[no_mangle]
pub unsafe extern "C" fn wdns_matcher_paused(m: *const WdnsMatcher, clock: *const WdnsClock) -> bool {
    guard(false, || Ok(m.as_ref().ok_or("matcher is NULL")?.0.paused(clock.as_ref().ok_or("clock is NULL")?.into())))
}

// MARK: - Modes (policy::ModeState)

#[repr(C)]
pub struct WdnsModeState {
    pub on_until: u64,
    pub focus: bool,
    pub off_until: u64,
}

fn mode_in(s: &WdnsModeState) -> ModeState {
    ModeState { on_until: s.on_until, focus: s.focus, off_until: s.off_until }
}

fn mode_out(m: ModeState, s: &mut WdnsModeState) {
    *s = WdnsModeState { on_until: m.on_until, focus: m.focus, off_until: m.off_until };
}

/// # Safety
/// `state` must be valid.
#[no_mangle]
pub unsafe extern "C" fn wdns_mode_is_on(state: *const WdnsModeState, now: u64, scheduled: bool) -> bool {
    state.as_ref().is_some_and(|s| mode_in(s).is_on(now, scheduled))
}

/// On for `seconds`, or until turned off when 0.
///
/// # Safety
/// `state` must be valid.
#[no_mangle]
pub unsafe extern "C" fn wdns_mode_turn_on(state: *mut WdnsModeState, now: u64, seconds: u64) {
    if let Some(s) = state.as_mut() {
        let mut m = mode_in(s);
        m.turn_on(now, seconds);
        mode_out(m, s);
    }
}

/// Off now; `window_end` is when the schedule window covering now ends, or 0.
///
/// # Safety
/// `state` must be valid.
#[no_mangle]
pub unsafe extern "C" fn wdns_mode_turn_off(state: *mut WdnsModeState, now: u64, window_end: u64) {
    if let Some(s) = state.as_mut() {
        let mut m = mode_in(s);
        m.turn_off(now, window_end);
        mode_out(m, s);
    }
}

// MARK: - Health

pub struct WdnsHealth(Mutex<Health>);

#[repr(C)]
pub struct WdnsHealthState {
    pub failures: u32,
    pub degraded: bool,
    pub filter_available: bool,
    pub fallback: u32,
    pub upstream: u32,
    pub route: u32,
}

/// `threshold` consecutive DoH failures mark the resolver degraded (at least 1).
#[no_mangle]
pub extern "C" fn wdns_health_new(threshold: u32) -> *mut WdnsHealth {
    Box::into_raw(Box::new(WdnsHealth(Mutex::new(Health::new(threshold)))))
}

/// # Safety
/// `h` must be NULL or from `wdns_health_new`, with no call on it running.
#[no_mangle]
pub unsafe extern "C" fn wdns_health_free(h: *mut WdnsHealth) {
    if !h.is_null() {
        drop(Box::from_raw(h));
    }
}

/// Applies a `policy::HealthEvent` and writes the new state to `out`.
/// Returns false for an unknown event.
///
/// # Safety
/// `h` must be from `wdns_health_new`; `out` NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn wdns_health_event(
    h: *const WdnsHealth,
    event: u32,
    arg: u32,
    out: *mut WdnsHealthState,
) -> bool {
    guard(false, || {
        let h = h.as_ref().ok_or("health is NULL")?;
        let event = HealthEvent::from_u32(event).ok_or("unknown health event")?;
        let mut state = h.0.lock().unwrap_or_else(|e| e.into_inner());
        state.apply(event, arg);
        write_health(*state, out);
        Ok(true)
    })
}

/// # Safety
/// `h` must be from `wdns_health_new`; `out` writable.
#[no_mangle]
pub unsafe extern "C" fn wdns_health_get(h: *const WdnsHealth, out: *mut WdnsHealthState) -> bool {
    guard(false, || {
        let h = h.as_ref().ok_or("health is NULL")?;
        write_health(*h.0.lock().unwrap_or_else(|e| e.into_inner()), out);
        Ok(true)
    })
}

unsafe fn write_health(s: Health, out: *mut WdnsHealthState) {
    if let Some(out) = out.as_mut() {
        *out = WdnsHealthState {
            failures: s.failures,
            degraded: s.degraded,
            filter_available: s.filter_available,
            fallback: s.fallback as u32,
            upstream: s.upstream as u32,
            route: s.route as u32,
        };
    }
}

// MARK: - Pause

#[no_mangle]
pub extern "C" fn wdns_pause_until(now: u64, seconds: u64) -> u64 {
    let mut pause = policy::Pause::new();
    pause.pause(now, seconds);
    pause.until
}

#[no_mangle]
pub extern "C" fn wdns_is_paused(now: u64, until: u64) -> bool {
    policy::Pause { until }.is_paused(now)
}

// MARK: - DNS

/// Copies the question name of `query` into `name` (NUL-terminated) and sets
/// `qtype`. Returns the name's length, or -1 if `query` isn't a query this
/// proxy reads (forward it untouched).
///
/// # Safety
/// `query` must point to `len` bytes; `name` to `name_cap` writable bytes; `qtype` writable.
#[no_mangle]
pub unsafe extern "C" fn wdns_dns_question(
    query: *const u8,
    len: usize,
    name: *mut c_char,
    name_cap: usize,
    qtype: *mut u16,
) -> i32 {
    guard(-1, || {
        if query.is_null() || name.is_null() || qtype.is_null() {
            return Err("NULL argument".into());
        }
        let q = dns::question(bytes_slice(query, len, "query")?).map_err(|e| format!("{e:?}"))?;
        if q.name.len() + 1 > name_cap {
            return Err("name buffer too small".into());
        }
        ptr::copy_nonoverlapping(q.name.as_ptr(), name as *mut u8, q.name.len());
        *name.add(q.name.len()) = 0;
        *qtype = q.qtype;
        Ok(q.name.len() as i32)
    })
}

/// Writes a SERVFAIL answer for `query` into `out`. Returns its length, or 0.
///
/// # Safety
/// `query` must point to `len` bytes and `out` to `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn wdns_dns_servfail(query: *const u8, len: usize, out: *mut u8, cap: usize) -> usize {
    guard(0, || {
        let r = dns::servfail_response(bytes_slice(query, len, "query")?).map_err(|e| format!("{e:?}"))?;
        copy_out(&r, out, cap)
    })
}

/// Whether a weekly window (days: bit 0 Sunday … bit 6 Saturday; start and
/// end in minutes of the day; end at or before start runs past midnight)
/// covers `weekday` at `minute`.
#[no_mangle]
pub extern "C" fn wdns_schedule_active(days: u8, start: u16, end: u16, weekday: u8, minute: u16) -> bool {
    protect::schedule_active(days, start, end, weekday, minute)
}

/// Whether a verdict's answer gets the short TTL: a pass due to a pause,
/// an allow or protection being off.
#[no_mangle]
pub extern "C" fn wdns_verdict_short_ttl(verdict: u32) -> bool {
    Verdict::from_code(verdict).is_some_and(policy::verdict_short_ttl)
}

/// The server name in the TLS ClientHello at `bytes`: its length when
/// written to `out` (NUL-terminated), 0 for none or not TLS, or minus the
/// number of bytes needed from the start of the connection.
///
/// # Safety
/// `bytes` must point to `len` bytes and `out` to `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn wdns_tls_sni(bytes: *const u8, len: usize, out: *mut c_char, cap: usize) -> i64 {
    guard(0, || {
        let input = bytes_slice(bytes, len, "bytes")?;
        Ok(match tls::client_hello_sni(input) {
            tls::Sni::Name(name) => {
                if out.is_null() || name.len() + 1 > cap {
                    return Err("output buffer too small".into());
                }
                ptr::copy_nonoverlapping(name.as_ptr(), out as *mut u8, name.len());
                *out.add(name.len()) = 0;
                name.len() as i64
            }
            tls::Sni::Need(n) => -(n as i64),
            tls::Sni::None => 0,
        })
    })
}

unsafe fn copy_out(bytes: &[u8], out: *mut u8, cap: usize) -> Result<usize, String> {
    if out.is_null() || bytes.len() > cap {
        return Err("output buffer too small".into());
    }
    ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
    Ok(bytes.len())
}

// MARK: - Bloom (iOS URL filter)

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixedBloomParams {
    bit_count: u32,
    hash_count: u32,
    seed: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BloomRequest {
    /// The selected lists' key files, one host per line; merged.
    selected_paths: Vec<String>,
    /// Every key in the shared database, one per line (optional when fixed is set).
    #[serde(default)]
    superset_path: String,
    #[serde(default)]
    allow: Vec<String>,
    tolerance: f64,
    #[serde(default)]
    max_tries: u32,
    #[serde(default)]
    base_seed: u64,
    /// Pre-verified fixed filter parameters for subset builds without a superset file.
    #[serde(default)]
    fixed: Option<FixedBloomParams>,
    /// The filter's bit array, as NEURLFilterPrefilter takes it.
    output_bits: String,
}

fn read_file(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))
}

/// One host per line, as slices of `text`.
fn hosts(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|l| !l.is_empty())
}

/// Builds and verifies a Bloom filter (build plan §10.1), writes its bit
/// array, and returns a JSON summary with the parameters the system needs.
///
/// # Safety
/// `request_json` must be a valid C string.
#[no_mangle]
pub unsafe extern "C" fn wdns_bloom_verify(request_json: *const c_char) -> *mut c_char {
    guard(ptr::null_mut(), || {
        let r: BloomRequest =
            serde_json::from_str(cstr(request_json, "request_json")?).map_err(|e| e.to_string())?;
        // Each file stays one buffer; the verifier works on slices of it.
        let selected_texts = r.selected_paths.iter().map(|p| read_file(p)).collect::<Result<Vec<_>, _>>()?;
        let selected: Vec<&str> = selected_texts.iter().flat_map(|t| hosts(t)).collect();
        let v = if let Some(fixed) = r.fixed {
            verify_fixed(&selected, &r.allow, fixed.bit_count, fixed.hash_count, fixed.seed, r.tolerance)
                .map_err(|e| e.to_string())?
        } else {
            let superset_text = read_file(&r.superset_path)?;
            let superset: Vec<&str> = hosts(&superset_text).collect();
            verify(&VerifyInput {
                selected: &selected,
                allow: &r.allow,
                superset: &superset,
                tolerance: r.tolerance,
                max_tries: r.max_tries,
                base_seed: r.base_seed,
            })
            .map_err(|e| match e {
                wdns_core::verify::VerifyError::NoCleanSeed { expected, .. }
                    if expected.raw_bit_count > wdns_core::verify::MAX_PREFILTER_BITS =>
                {
                    format!(
                        "WDNS_PREFILTER_OVER_LIMIT:{}:{}",
                        expected.raw_bit_count,
                        wdns_core::verify::MAX_PREFILTER_BITS
                    )
                }
                other => other.to_string(),
            })?
        };
        wdns_core::snapshot::write_atomically(std::path::Path::new(&r.output_bits), &v.filter.bits)
            .map_err(|e| format!("cannot write the filter: {e}"))?;
        let summary = serde_json::json!({
            "seed": v.seed,
            "tries": v.tries,
            "bit_count": v.filter.bit_count,
            "raw_bit_count": v.expected.raw_bit_count,
            "hash_count": v.filter.hash_count,
            "item_count": v.filter.item_count,
            "excluded_checked": v.excluded_checked,
            "allowlist_keys_checked": v.allowlist_keys_checked,
            "allowed_out": v.allowed_out,
            "conflicts": v.conflicts,
            "expected": v.expected,
        });
        to_c(summary.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_come_back_through_last_error_and_panics_are_caught() {
        unsafe {
            let bad = CString::new("{not json").unwrap();
            assert!(wdns_build(bad.as_ptr()).is_null());
            assert!(!CStr::from_ptr(wdns_last_error()).to_str().unwrap().is_empty());
            assert!(wdns_build(ptr::null()).is_null());
            assert_eq!(CStr::from_ptr(wdns_last_error()).to_str().unwrap(), "request_json is NULL");
            let caught = guard(7, || -> Result<i32, String> { panic!("boom") });
            assert_eq!(caught, 7);
            assert_eq!(CStr::from_ptr(wdns_last_error()).to_str().unwrap(), "wdns: internal panic");
        }
    }

    #[test]
    fn matcher_round_trip_through_the_c_abi() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("s.bin");
        let request = serde_json::json!({
            "generation": 1,
            "lists": [{"id": "x", "text": "ads.example.com\n"}],
            "output": out.to_str().unwrap(),
        })
        .to_string();
        unsafe {
            let report = wdns_build(CString::new(request).unwrap().as_ptr());
            assert!(!report.is_null());
            wdns_string_free(report);
            let m = wdns_matcher_new();
            let path = CString::new(out.to_str().unwrap()).unwrap();
            assert_eq!(wdns_matcher_swap(m, path.as_ptr()), 1);
            assert_eq!(wdns_matcher_swap(m, path.as_ptr()), 0);
            assert_eq!(wdns_matcher_generation(m), 1);
            let q = CString::new("t.ads.example.com.").unwrap();
            let v = wdns_matcher_lookup(m, q.as_ptr(), ptr::null(), true, false);
            assert!(wdns_verdict_is_block(v));
            wdns_matcher_free(m);
        }
    }

    #[test]
    fn dns_through_the_c_abi() {
        let q = dns::query(5, "Ads.Example.com", dns::TYPE_A);
        let mut name = [0 as c_char; 256];
        let mut qtype = 0u16;
        let mut out = [0u8; 512];
        unsafe {
            let n = wdns_dns_question(q.as_ptr(), q.len(), name.as_mut_ptr(), name.len(), &mut qtype);
            assert_eq!(n, 15);
            assert_eq!(CStr::from_ptr(name.as_ptr()).to_str().unwrap(), "ads.example.com");
            assert_eq!(qtype, 1);
            // A bypass check, answered blocked with its reason, and a
            // buffer too small for the answer.
            let m = wdns_matcher_new();
            let settings = CString::new(r#"{"enabled":true}"#).unwrap();
            assert!(wdns_matcher_settings(m, settings.as_ptr()));
            let doh = dns::query(6, "dns.google", dns::TYPE_A);
            let host = CString::new("dns.google").unwrap();
            let clock = WdnsClock { now: 1, weekday: 1, minute: 0 };
            let mut plan = WdnsPlan { verdict: 0, answer: false, log: false, reason: [0; 320] };
            let len = wdns_matcher_plan(m, doh.as_ptr(), doh.len(), host.as_ptr(), ptr::null(), &clock, &mut plan, out.as_mut_ptr(), out.len());
            assert_eq!(len, doh.len() + 16);
            assert!(plan.answer && plan.log && wdns_verdict_is_block(plan.verdict));
            assert_eq!(CStr::from_ptr(plan.reason.as_ptr()).to_str().unwrap(), "bypass:doh");
            assert_eq!(wdns_matcher_plan(m, doh.as_ptr(), doh.len(), host.as_ptr(), ptr::null(), &clock, &mut plan, out.as_mut_ptr(), 4), 0);
            wdns_matcher_free(m);
        }
    }
}
