/*
 * C ABI of wdns-core (src/ffi.rs), used by the wDNS app and its system
 * extension through module.modulemap.
 *
 * Ownership: every char * a function returns is owned by the caller and
 * released with wdns_string_free. Handles from *_new are released with the
 * matching *_free.
 *
 * Failure: functions return NULL, 0, false or -1. wdns_last_error returns the
 * message for the last call on the calling thread; it is valid until that
 * thread's next wdns call and must not be freed.
 *
 * Threading: a WdnsMatcher and a WdnsHealth may be used from many threads at
 * once. Free them only after every call on them has returned.
 */
#ifndef WDNS_H
#define WDNS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct WdnsMatcher WdnsMatcher;
typedef struct WdnsHealth WdnsHealth;

const char *wdns_last_error(void);
void wdns_string_free(char *s);

/* The snapshot format this build reads and writes. */
uint32_t wdns_snapshot_format(void);

/* Lists and snapshots ---------------------------------------------------- */

/* Request JSON: {generation, lists: [{id, path | text}], user_block,
 * user_allow, exceptions, apps: [{app, always_allow, allow, block}], output}.
 * Writes the snapshot to output atomically and returns a report JSON. */
char *wdns_build(const char *request_json);

/* Accept, ignore and reject counts for one list file, as JSON. */
char *wdns_list_report(const char *path);

/* Which lists block or allow a name: request {"name", "lists": [[id, path]]},
 * reply [{"id", "block", "allow"}]. */
char *wdns_explain(const char *request_json);

/* Lowercase, no trailing dot, Punycode. NULL for names DNS can't match. */
char *wdns_normalize_domain(const char *name);
/* Normalized domain or host/path prefix (up to 4 path segments) for iOS URL Filter. */
char *wdns_normalize_url_key(const char *entry);
/* One adblock rule (||example.com^$all) as a domain, or with paths also
 * host/path; an exception keeps its @@. NULL when it can't be kept as written. */
char *wdns_convert_rule(const char *rule, bool paths);

WdnsMatcher *wdns_matcher_new(void);
void wdns_matcher_free(WdnsMatcher *matcher);

/* 1 swapped, 0 valid but not newer, -1 rejected (see wdns_last_error). */
int32_t wdns_matcher_swap(const WdnsMatcher *matcher, const char *path);
uint64_t wdns_matcher_generation(const WdnsMatcher *matcher);
uint64_t wdns_matcher_block_count(const WdnsMatcher *matcher);

/* Verdict codes (policy::Verdict). Codes of 16 and above block. */
enum {
    WDNS_PASS_DEFAULT = 0,
    WDNS_PASS_DISABLED = 1,
    WDNS_PASS_PAUSED = 2,
    WDNS_PASS_APP_ALWAYS_ALLOW = 3,
    WDNS_PASS_APP_ALLOW = 4,
    WDNS_PASS_USER_ALLOW = 5,
    WDNS_PASS_EXCEPTION = 6,
    WDNS_PASS_LIST_ALLOW = 7,
    WDNS_BLOCK_APP = 16,
    WDNS_BLOCK_USER = 17,
    WDNS_BLOCK_LIST = 18,
};

/* app is the requester's signing identifier, or NULL. */
uint32_t wdns_matcher_lookup(const WdnsMatcher *matcher, const char *qname, const char *app,
                             bool enabled, bool paused);
bool wdns_verdict_is_block(uint32_t verdict);
/* A pass due to a pause, an allow or protection being off: cap its TTL. */
bool wdns_verdict_short_ttl(uint32_t verdict);

/* Filter: one DNS question, start to finish (core filter.rs) -------------- */

typedef struct WdnsClock {
    uint64_t now;     /* Unix seconds */
    uint8_t weekday;  /* 0 Sunday ... 6 Saturday, local time */
    uint16_t minute;  /* minute of the local day */
} WdnsClock;

typedef struct WdnsPlan {
    uint32_t verdict;
    bool answer;      /* answer with the bytes written to out; else forward */
    bool log;         /* record it in the lookup log */
    char reason[320]; /* "mode:Work", "bypass:doh", "cname:x", "rebinding" or "" */
} WdnsPlan;

/* Settings JSON as the app writes it. False when it can't be read. */
bool wdns_matcher_settings(const WdnsMatcher *matcher, const char *json);
/* Returns the answer's length in out when plan->answer, else 0. */
size_t wdns_matcher_plan(const WdnsMatcher *matcher, const uint8_t *query, size_t len, const char *name,
                         const char *app, const WdnsClock *clock, WdnsPlan *plan, uint8_t *out, size_t cap);
/* plan->verdict is the forwarded verdict on entry. Writes the answer to give
 * and returns its length; plan->answer and plan->reason are set when the
 * upstream's response is blocked after all (CNAME cloaking, rebinding). */
size_t wdns_matcher_review(const WdnsMatcher *matcher, const uint8_t *query, size_t len, const char *name,
                           const char *app, const uint8_t *response, size_t response_len, bool split,
                           const WdnsClock *clock, WdnsPlan *plan, uint8_t *out, size_t cap);
/* The verdict for a connection's server name, with modes and allows for a while. */
uint32_t wdns_matcher_check(const WdnsMatcher *matcher, const char *name, const char *app,
                            const WdnsClock *clock, WdnsPlan *plan);
bool wdns_matcher_paused(const WdnsMatcher *matcher, const WdnsClock *clock);

/* Modes (policy ModeState) ------------------------------------------------- */

typedef struct WdnsModeState {
    uint64_t on_until;
    bool focus;
    uint64_t off_until;
} WdnsModeState;

/* scheduled: the mode's schedule covers now. */
bool wdns_mode_is_on(const WdnsModeState *state, uint64_t now, bool scheduled);
/* On for seconds, or until turned off when 0. */
void wdns_mode_turn_on(WdnsModeState *state, uint64_t now, uint64_t seconds);
/* window_end: when the schedule window covering now ends, or 0. */
void wdns_mode_turn_off(WdnsModeState *state, uint64_t now, uint64_t window_end);

/* Resolver and filter health (build plan 10.5) ---------------------------- */

enum {
    WDNS_EVENT_DOH_OK = 0,
    WDNS_EVENT_DOH_FAIL = 1,
    WDNS_EVENT_FILTER_LOADED = 2,
    WDNS_EVENT_FILTER_FAILED = 3,
    WDNS_EVENT_SET_FALLBACK = 4, /* arg: WDNS_FALLBACK_* */
    WDNS_EVENT_SET_UPSTREAM = 5, /* arg: WDNS_UPSTREAM_* */
};
enum { WDNS_FALLBACK_REFUSE = 0, WDNS_FALLBACK_SYSTEM = 1 };
enum { WDNS_UPSTREAM_ENCRYPTED = 0, WDNS_UPSTREAM_SYSTEM = 1 };
enum { WDNS_ROUTE_DOH = 0, WDNS_ROUTE_PLAINTEXT = 1 };

typedef struct WdnsHealthState {
    uint32_t failures;
    bool degraded;
    bool filter_available;
    uint32_t fallback;
    uint32_t upstream;
    uint32_t route;
} WdnsHealthState;

WdnsHealth *wdns_health_new(uint32_t threshold);
void wdns_health_free(WdnsHealth *health);
bool wdns_health_event(const WdnsHealth *health, uint32_t event, uint32_t arg, WdnsHealthState *out);
bool wdns_health_get(const WdnsHealth *health, WdnsHealthState *out);

/* Pause ------------------------------------------------------------------- */

/* now + min(seconds, one day). */
uint64_t wdns_pause_until(uint64_t now, uint64_t seconds);
bool wdns_is_paused(uint64_t now, uint64_t until);

/* DNS wire format --------------------------------------------------------- */

/* Returns the question name's length (written NUL-terminated to name), or -1
 * when the message isn't a query this proxy reads. */
int32_t wdns_dns_question(const uint8_t *query, size_t len, char *name, size_t name_cap, uint16_t *qtype);
size_t wdns_dns_servfail(const uint8_t *query, size_t len, uint8_t *out, size_t cap);
/* days: bit 0 Sunday … bit 6 Saturday; minutes of the day; wraps midnight. */
bool wdns_schedule_active(uint8_t days, uint16_t start, uint16_t end, uint8_t weekday, uint16_t minute);

/* TLS ------------------------------------------------------------------- */

/* The server name in a TLS ClientHello: its length (written to out with a
 * NUL), 0 for none or not TLS, or minus the bytes needed from the start. */
int64_t wdns_tls_sni(const uint8_t *bytes, size_t len, char *out, size_t cap);

/* Bloom filter (iOS URL filter) ------------------------------------------- */

/* Request JSON: {selected_paths, superset_path, allow, tolerance, max_tries,
 * base_seed, output_bits}. Writes the filter's bit array to output_bits and
 * returns a summary JSON (seed, bit_count, hash_count, ...). */
char *wdns_bloom_verify(const char *request_json);

#ifdef __cplusplus
}
#endif

#endif
