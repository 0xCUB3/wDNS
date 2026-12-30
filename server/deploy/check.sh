#!/usr/bin/env bash
# Runs in the ops container every 10 minutes (cron, cloud-init.yaml) and
# checks what devices use, from outside: a lookup through the public OHTTP
# gateway (ohttp-probe stands in for Apple's relay) for Apple's test key and
# a key of the served release, the issuer, the submit service, and the
# manifest on the download server, which must be under 36 hours old; and
# capacity/scaling thresholds (docs/scaling.md): 15-minute load under 60% of
# cores, memory used under 85% (from MemAvailable), disk under 80% full,
# evaluation-key files under 500,000, and no key a device could still use
# evicted in the last day, here or on a server autoscale.py added.
# Alerts only when the set of failing checks changes, including when
# everything recovers.
set -uo pipefail
STATE="$WDNS_BUILD/check-state"
TOKEN="$(cat "$WDNS_BUILD/dev-token")"
problems=()   # "check: detail"; the state compares the check names only
GATEWAY_URL="${GATEWAY_URL:-https://$GATEWAY_SITE}"
ISSUER_URL="${ISSUER_URL:-https://$ISSUER_SITE}"
SUBMIT_URL="${SUBMIT_URL:-http://submit:8085}"
MANIFEST_MAX_HOURS="${MANIFEST_MAX_HOURS:-36}"
LOAD_MAX_RATIO="${LOAD_MAX_RATIO:-0.6}"
DISK_MAX_PCT="${DISK_MAX_PCT:-80}"
MEM_MAX_PCT="${MEM_MAX_PCT:-85}"
EVAL_KEYS_MAX="${EVAL_KEYS_MAX:-500000}"
EVAL_KEYS_DIR="${EVAL_KEYS_DIR:-$WDNS_BUILD/evaluation-keys}"
PROBE=""
IPROBE=""
trap 'kill "${PROBE:-}" "${IPROBE:-}" 2>/dev/null || true' EXIT

SERVED="$(sed -n 's#.*"fileStem": "\([^"]*\)/url".*#\1#p' "$WDNS_BUILD/service-config.json" | tail -1)"
if [ -z "$SERVED" ] || [ ! -s "$SERVED/superset.txt" ]; then
    problems+=("lookup through the gateway: no superset.txt in the served release")
else
    ohttp-probe 127.0.0.1:8091 "$GATEWAY_URL" "$PIR_HOST" >/dev/null 2>&1 &
    PROBE=$!
    for _ in $(seq 40); do   # up to 10 s for the probe to listen
        kill -0 "$PROBE" 2>/dev/null || break
        (exec 3<>/dev/tcp/127.0.0.1/8091) 2>/dev/null && break
        sleep 0.25
    done
    if ! OUT="$(Canary http://127.0.0.1:8091 "$TOKEN" "${WDNS_USECASE:-skula.wDNS.url.filtering}" \
            --blocked "www.apple.com/url-filter-test" --blocked "$(head -1 "$SERVED/superset.txt")" --allowed example.com 2>&1)"; then
        problems+=("lookup through the gateway: $(grep -m1 FAIL <<<"$OUT" || tail -1 <<<"$OUT")")
    fi
    kill "$PROBE" 2>/dev/null
fi

curl -sf --max-time 15 -o /dev/null -H "Authorization: Bearer $TOKEN" "$ISSUER_URL/token-key-for-user-token" \
    || problems+=("issuer: $ISSUER_URL")

# Verify OHTTP gateway also allows and forwards Privacy Pass issuer requests (ciphermld sends them via OHTTP).
ohttp-probe 127.0.0.1:8092 "$GATEWAY_URL" "$ISSUER_SITE" >/dev/null 2>&1 &
IPROBE=$!
for _ in $(seq 40); do
    kill -0 "$IPROBE" 2>/dev/null || break
    (exec 3<>/dev/tcp/127.0.0.1/8092) 2>/dev/null && break
    sleep 0.25
done
curl -sf --max-time 15 -o /dev/null -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8092/token-key-for-user-token" \
    || problems+=("issuer through the gateway: $ISSUER_SITE")
kill "$IPROBE" 2>/dev/null || true

curl -sf --max-time 5 -o /dev/null "$SUBMIT_URL/health" || problems+=("submit: $SUBMIT_URL")

if MANIFEST="$(curl -sf --max-time 15 "$DOWNLOADS_URL/manifest.json")"; then
    AGE="$(python3 -I -c 'import json, sys, datetime as d
v = json.loads(sys.argv[1])["version"]
t = d.datetime.strptime(v, "%Y%m%d%H%M").replace(tzinfo=d.timezone.utc)
print(int((d.datetime.now(d.timezone.utc) - t).total_seconds() // 3600))' "$MANIFEST" 2>/dev/null || echo unknown)"
    [ "$AGE" != unknown ] && [ "$AGE" -lt "$MANIFEST_MAX_HOURS" ] || problems+=("manifest age: $AGE hours (limit $MANIFEST_MAX_HOURS)")
else
    problems+=("manifest: $DOWNLOADS_URL")
fi

# Containers see the host's load average.
read -r _ _ LOAD15 _ < /proc/loadavg
CORES="$(nproc)"
if [ -z "$(find "$WDNS_BUILD/nightly-started" -mmin -30 2>/dev/null)" ]; then
    python3 -I -c 'import sys; sys.exit(0 if float(sys.argv[1]) / int(sys.argv[2]) < float(sys.argv[3]) else 1)' "$LOAD15" "$CORES" "$LOAD_MAX_RATIO" \
        || problems+=("load: $LOAD15 on $CORES cores over 15 minutes (limit ${LOAD_MAX_RATIO}x)")
fi

# Host memory used, excluding reclaimable page cache (MemAvailable).
if [ -r /proc/meminfo ]; then
    MEM_PCT="$(python3 -I -c '
info = {}
for line in open("/proc/meminfo"):
    parts = line.split()
    if len(parts) >= 2:
        info[parts[0].rstrip(":")] = int(parts[1])
total = info.get("MemTotal", 0)
avail = info.get("MemAvailable", total)
print(int(round(100.0 * (total - avail) / total)) if total > 0 else 0)' 2>/dev/null || echo 0)"
    [ "$MEM_PCT" -lt "$MEM_MAX_PCT" ] || problems+=("memory: $MEM_PCT% used (limit $MEM_MAX_PCT%)")
fi

# Evaluation keys and a week of databases share this disk.
USED="$(df -P "$WDNS_BUILD" | awk 'NR == 2 { print $5 + 0 }')"
[ "${USED:-0}" -lt "$DISK_MAX_PCT" ] || problems+=("disk: $USED% full (limit $DISK_MAX_PCT%)")

# EvaluationKeyStore keeps them in live/ and used/ (a live key has a .ts sidecar).
if [ -d "$EVAL_KEYS_DIR" ]; then
    EVAL_KEYS="$(find "$EVAL_KEYS_DIR/live" "$EVAL_KEYS_DIR/used" -type f ! -name '*.ts' 2>/dev/null | wc -l | tr -d ' ')"
    [ "$EVAL_KEYS" -lt "$EVAL_KEYS_MAX" ] || problems+=("evaluation keys: $EVAL_KEYS files (limit $EVAL_KEYS_MAX)")
fi

# A device whose live key is evicted gets no answers until it uploads another.
# Each line is "<evicted since the start> <when, in seconds since 1970>".
NOW_S="$(date +%s)"
for f in "$EVAL_KEYS_DIR/evictions" "$WDNS_BUILD"/pool/nodes/*/evictions; do
    [ -s "$f" ] || continue
    read -r EVICTED LAST _ < "$f"
    if [[ "$EVICTED" =~ ^[0-9]+$ && "$LAST" =~ ^[0-9]+$ ]] && [ $((NOW_S - LAST)) -lt 86400 ]; then
        WHERE="$(basename "$(dirname "$f")")"; [ "$WHERE" = evaluation-keys ] && WHERE="this server"
        problems+=("evicted live keys: $EVICTED so far on $WHERE; the disk is too small for its devices")
    fi
done

# autoscale.py runs every minute while it's on or has servers.
if [ -f "$WDNS_BUILD/pool/heartbeat" ] && [ -z "$(find "$WDNS_BUILD/pool/heartbeat" -mmin -30)" ]; then
    problems+=("autoscale: hasn't finished a run in 30 minutes; see /var/log/wdns-autoscale.log")
fi

NOW="ok"; DETAIL=""
if [ ${#problems[@]} -gt 0 ]; then
    NOW="$(printf '%s\n' "${problems[@]}" | cut -d: -f1 | paste -sd, -)"
    DETAIL="$(printf '%s\n' "${problems[@]}")"
fi
BEFORE="$(cat "$STATE" 2>/dev/null || echo ok)"
# Record the state only once its alert went out, so a failed ntfy.sh is retried next run.
if [ "$NOW" = "$BEFORE" ]; then
    echo "$NOW" > "$STATE"
elif [ "$NOW" = ok ]; then
    notify.sh "Recovered: everything passes again." && echo "$NOW" > "$STATE"
else
    notify.sh "Failing: $DETAIL" && echo "$NOW" > "$STATE"
fi
echo "$NOW"
[ "$NOW" = ok ]
