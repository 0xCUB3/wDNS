#!/usr/bin/env bash
# Makes a database built by build.sh the one that's served, or rolls back to
# an earlier one: release.sh <version>.
#
# Order matters: the PIR database switches first, then the manifest. A
# device builds its filter from the manifest, and that filter must never
# point at keys the PIR server doesn't have yet (plan: publish the database
# before the prefilter that depends on it). iOS asks with the parameters of
# the database it last fetched and doesn't fetch new ones for a day or more;
# parameters that are gone fail open (410), so that device would block
# nothing. A release with the same parameters (build.sh keeps them fixed)
# replaces the one served; one with new parameters is served beside the old
# ones, each until it's a week old (WDNS_KEEP_DAYS, 7). They're listed in
# service-config.json, oldest first, so a restart loads them all again.
#
#   build/www/manifest.json        the current release, with its file path
#   build/www/lists/url-paths.txt  stable, readable link for the app's list details
#   build/www/v/<version>/         that version's downloads (a copy of its public/)
#   build/service-config.json      what PIRService serves (reloaded on SIGHUP)
#   build/releases.log             when each version was released
#
# With PIR servers added by autoscale.py, step 2 also waits until every one of
# them serves this release (publish_to_pool).
#
# On the server (server/deploy) builds live in WDNS_BUILD (/data), the PIR
# service is WDNS_PIR_URL, and with R2_ENDPOINT, R2_ACCESS_KEY_ID and
# R2_SECRET_ACCESS_KEY set the downloads go to the R2 bucket R2_BUCKET
# instead of build/www, under the same paths.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
VERSION="${1:?usage: release.sh <version> [--no-canary]}"
NO_CANARY=false; [ "${2:-}" = "--no-canary" ] && NO_CANARY=true
BUILD="${WDNS_BUILD:-$HERE/build}"
OUT="$BUILD/$VERSION"
WWW="$BUILD/www"
TOKEN_FILE="$BUILD/dev-token"
PIR_URL="${WDNS_PIR_URL:-http://localhost:8080}"
# <bundle ID>.url.filtering: iOS asks for this use case (Apple onboarding).
USECASE="${WDNS_USECASE:-skula.wDNS.url.filtering}"
[ -f "$OUT/url-0.bin" ] && [ -f "$OUT/public/manifest.json" ] || { echo "no build $VERSION"; exit 1; }
[ -s "$TOKEN_FILE" ] || ( umask 077; openssl rand -base64 24 | tr -d '\n' > "$TOKEN_FILE.$$.tmp" && mv -f "$TOKEN_FILE.$$.tmp" "$TOKEN_FILE" )

# A version's files are published before anything points at them. They never
# change, but caches keep them a day at most: nightly.sh deletes old versions,
# and what users added has to go with them.
r2_put() { # file key cache-control content-type
    curl -sf --retry 3 --retry-delay 2 --retry-all-errors --connect-timeout 15 --max-time 120 \
        --aws-sigv4 "aws:amz:auto:s3" --user "$R2_ACCESS_KEY_ID:$R2_SECRET_ACCESS_KEY" \
        -H "Cache-Control: $3" -H "Content-Type: $4" -T "$1" "$R2_ENDPOINT/$R2_BUCKET/$2" >/dev/null
}
export -f r2_put
if [ -n "${R2_ENDPOINT:-}" ]; then
    export R2_ENDPOINT R2_BUCKET="${R2_BUCKET:-wdns-downloads}" R2_ACCESS_KEY_ID R2_SECRET_ACCESS_KEY OUT VERSION
    (cd "$OUT/public" && find . -name '*.gz' -print0) | \
        xargs -0 -n 1 -P 4 bash -c '[ -n "$1" ] || exit 0; f="${1#./}"; r2_put "$OUT/public/$f" "v/$VERSION/$f" "public, max-age=86400" application/gzip || exit 255' _
    echo "uploaded v/$VERSION/ to R2"
else
    # A copy, not a link: the web server then needs only www, not the
    # directory beside it that holds the issuer keys.
    rm -rf "$WWW/v/$VERSION"
    mkdir -p "$WWW/v/$VERSION"
    cp -R "$OUT/public/." "$WWW/v/$VERSION/"
fi

# What's served now, oldest first; the last is the release being replaced,
# to pick canary keys only this one has.
SERVED=$(sed -n 's#.*"fileStem": "\(.*\)/url".*#\1#p' "$BUILD/service-config.json" 2>/dev/null || true)
PREVIOUS_DIR=$(tail -1 <<<"$SERVED")
KEEP_DAYS="${WDNS_KEEP_DAYS:-7}"
params() { cat "$1"/url-*.params.txtpb | cksum; }
# Those with other parameters built in the last KEEP_DAYS, then this one
# (the newest is what /config hands out).
DIRS=$({ { grep -vx "$OUT" <<<"$SERVED" || true; } | while read -r d; do
    if [ -n "$(find "$d/url-0.bin" -mtime "-$KEEP_DAYS" 2>/dev/null)" ] && [ "$(params "$d")" != "$(params "$OUT")" ]; then echo "$d"; fi
done; echo "$OUT"; })

# 1. The PIR database. The previous config is kept to roll back to.
[ -f "$BUILD/service-config.json" ] && cp "$BUILD/service-config.json" "$BUILD/service-config.previous.json"
{
    printf '{\n  "tokens": ["%s"],\n  "usecases": [\n' "$(cat "$TOKEN_FILE")"
    while read -r dir; do
        [ "$dir" = "$OUT" ] && sep="" || sep=","
        printf '    { "fileStem": "%s/url", "shardCount": %s, "name": "%s", "versionCount": %s }%s\n' \
            "$dir" "$(ls "$dir"/url-*.bin | wc -l | tr -d ' ')" "$USECASE" "$(wc -l <<<"$DIRS" | tr -d ' ')" "$sep"
    done <<<"$DIRS"
    printf '  ]\n}\n'
} > "$BUILD/service-config.json.$$.tmp"
mv -f "$BUILD/service-config.json.$$.tmp" "$BUILD/service-config.json"

# SIGHUP makes PIRService load service-config.json again (every listed database,
# a few seconds each), then write its SHA256 to service-config.json.reloaded.
# Returns 1 if PIRService isn't running. An older PIRService that never writes
# .reloaded is not waited for beyond the reload's expected time.
reload_pir() {
    local cfg="$BUILD/service-config.json" marker="$BUILD/service-config.json.reloaded"
    local want count s had_marker=0
    [ -f "$marker" ] && had_marker=1
    want=$(python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$cfg")
    count=$(grep -c '"fileStem"' "$cfg" || true)
    pkill -HUP -f "PIRService .*--issuer-keys" || return 1
    for ((s = 1; s <= 90; s++)); do
        sleep 1
        if [ -f "$marker" ] && [ "$(cat "$marker")" = "$want" ]; then return 0; fi
        if [ "$had_marker" = 0 ] && [ ! -f "$marker" ] && [ "$s" -ge $((5 + 10 * count)) ]; then
            echo "note: PIRService writes no $marker (an older binary); not waiting for the reload"
            return 0
        fi
    done
    echo "error: PIRService hasn't confirmed the reload after 90 s" >&2
    return 2
}
# The other PIR servers copy pool/service-config.json and its databases, which
# appear there only once the canary passed here. autoscale.py lists the
# servers that get lookups in pool/pir-nodes and writes the config's SHA256 to
# pool/pir-synced when all of them serve it, or are out of the pool. Alone,
# there's nothing to wait for; autoscale.py was never on without pool/.
POOL="$BUILD/pool"
offer_to_pool() {
    [ -d "$POOL" ] || return 0
    cp "$BUILD/service-config.json" "$POOL/service-config.json.$$.tmp"
    mv -f "$POOL/service-config.json.$$.tmp" "$POOL/service-config.json"
}
publish_to_pool() {
    offer_to_pool
    local want s poll="${WDNS_POOL_POLL:-5}"
    want=$(python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$BUILD/service-config.json")
    # The list is read after the config is offered, and autoscale.py reads
    # them the other way round: a server joining now is either in the list or
    # gets this release first.
    for ((s = 0; s < ${WDNS_POOL_WAIT:-1800}; s += poll)); do
        [ -s "$POOL/pir-nodes" ] || return 0
        [ "$(cat "$POOL/pir-synced" 2>/dev/null)" = "$want" ] && { echo "every PIR server serves $VERSION"; return 0; }
        sleep "$poll"
    done
    echo "error: not every PIR server serves $VERSION after ${WDNS_POOL_WAIT:-1800} s: $(paste -sd' ' - < "$POOL/pir-nodes")" >&2
    return 1
}
rollback() {
    if [ -f "$BUILD/service-config.previous.json" ]; then
        mv -f "$BUILD/service-config.previous.json" "$BUILD/service-config.json"
        reload_pir || true
        offer_to_pool
    fi
}
rc=0; reload_pir || rc=$?
if [ "$rc" -eq 0 ]; then
    echo "PIRService now serves $VERSION"
elif [ "$rc" -eq 1 ]; then
    echo "PIRService isn't running; it serves $VERSION when started"
else
    echo "reload failed; restoring the previous database" >&2
    rollback
    exit 1
fi

# 2. The canary (canary/, built with swift build -c release): two keys of
# this release must be found and a domain no list blocks must not. The keys
# are ones the previous release lacks where possible, so a reload that
# silently failed (the old database still served) fails the canary too. If
# it fails, the previous database is put back and the manifest is left
# alone, so devices never build against this release. New keys are often ones
# users added, so neither this script nor the canary prints them.
CANARY="$(command -v Canary || echo "$HERE/canary/.build/release/Canary")"
if [ -x "$CANARY" ] && pgrep -f "PIRService .*--issuer-keys" >/dev/null; then
    BLOCKED_KEYS=()
    if [ -n "$PREVIOUS_DIR" ] && [ "$PREVIOUS_DIR" != "$OUT" ] && [ -f "$PREVIOUS_DIR/superset.txt" ]; then
        # sed reads to the end: head would close the pipe early, comm would
        # die of SIGPIPE when many keys are new, and pipefail would stop the
        # release after the switch but before the canary could roll it back.
        while IFS= read -r k; do
            [ -n "$k" ] && BLOCKED_KEYS+=(--blocked "$k")
        done < <(LC_ALL=C comm -13 "$PREVIOUS_DIR/superset.txt" "$OUT/superset.txt" | sed -n 1,2p)
    fi
    if [ ${#BLOCKED_KEYS[@]} -eq 0 ]; then
        echo "no keys new in this release; the canary can't tell it from the previous one"
        while IFS= read -r k; do
            [ -n "$k" ] && BLOCKED_KEYS+=(--blocked "$k")
        done < <(head -2 "$OUT/superset.txt")
    fi
    if ! "$CANARY" "$PIR_URL" "$(cat "$TOKEN_FILE")" "$USECASE" "${BLOCKED_KEYS[@]}" --allowed example.com; then
        echo "canary failed; restoring the previous database"
        rollback
        exit 1
    fi
elif $NO_CANARY; then
    echo "canary skipped (--no-canary)"
else
    echo "the canary isn't built (cd canary && swift build -c release) or PIRService isn't running;"
    echo "not publishing. Pass --no-canary to release anyway."
    exit 1
fi

if ! publish_to_pool; then
    echo "restoring the previous database"
    rollback
    exit 1
fi

# 3. The manifest.
mkdir -p "$WWW"
[ -f "$WWW/manifest.json" ] && cp "$WWW/manifest.json" "$WWW/manifest.json.prev.$$" || true
python3 -I - "$OUT/public/manifest.json" "$WWW/manifest.json" "$VERSION" <<'PY'
import json, os, sys
source, target, version = sys.argv[1:]
with open(source) as f:
    m = json.load(f)
m["version"] = version
m["base"] = f"v/{version}/"
tmp = f"{target}.{os.getpid()}.tmp"
with open(tmp, "w") as f:
    json.dump(m, f, indent=1)
os.replace(tmp, target)
PY
if [ -n "${R2_ENDPOINT:-}" ]; then
    if ! r2_put "$WWW/manifest.json" manifest.json no-cache application/json; then
        echo "manifest upload failed; restoring the previous database" >&2
        [ -f "$WWW/manifest.json.prev.$$" ] && mv -f "$WWW/manifest.json.prev.$$" "$WWW/manifest.json" || rm -f "$WWW/manifest.json"
        rollback
        exit 1
    fi
fi
rm -f "$WWW/manifest.json.prev.$$"

# Publish the exact rules shipped to devices, including on rollback.
if [ -f "$OUT/public/lists/url-paths.txt.gz" ]; then
    mkdir -p "$WWW/lists"
    if gzip -dc "$OUT/public/lists/url-paths.txt.gz" > "$WWW/lists/url-paths.txt.$$.tmp"; then
        mv -f "$WWW/lists/url-paths.txt.$$.tmp" "$WWW/lists/url-paths.txt"
    else
        rm -f "$WWW/lists/url-paths.txt.$$.tmp"
        exit 1
    fi
    if [ -n "${R2_ENDPOINT:-}" ]; then
        r2_put "$WWW/lists/url-paths.txt" lists/url-paths.txt no-cache 'text/plain; charset=utf-8'
    fi
fi
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $VERSION" >> "$BUILD/releases.log"
echo "released $VERSION"
