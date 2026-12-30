#!/usr/bin/env bash
# Nightly build, canary-gated release, old-version cleanup (keeps served, rollback,
# and newest 5), and yesterday's usage report. Failures alert via notify.sh.
set -euo pipefail
trap 'notify.sh "Nightly release failed at line $LINENO; the previous release is still served."' ERR
VERSION="$(date -u +%Y%m%d%H%M)"
touch "$WDNS_BUILD/nightly-started"
nice -n 10 build.sh "$VERSION" >/dev/null
release.sh "$VERSION"

cd "$WDNS_BUILD"
# R2 files still to delete, one key a line. A version's are written here before
# its directory goes, so a delete that fails is tried again the next night.
R2_DELETES="$WDNS_BUILD/r2-deletes"
SERVED="$(sed -n 's#.*"fileStem": "[^"]*/\([^/]*\)/url".*#\1#p' service-config.json service-config.previous.json 2>/dev/null)"
for v in $(ls -d [0-9]*/ 2>/dev/null | tr -d / | sort | head -n -5); do
    if ! grep -qx "$v" <<<"$SERVED"; then
        if [ -n "${R2_ENDPOINT:-}" ] && [ -d "$v/public" ]; then
            (cd "$v/public" && find . -type f) | sed "s#^\./#v/$v/#" >> "$R2_DELETES"
        fi
        rm -rf "$v" "www/v/$v"
    fi
done
if [ -n "${R2_ENDPOINT:-}" ] && [ -s "$R2_DELETES" ]; then
    # Prints the keys that are left. Deleting one that's already gone succeeds.
    tr '\n' '\0' < "$R2_DELETES" | xargs -0 -n 1 -P 4 sh -c '
        curl -sf --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 60 \
            --aws-sigv4 "aws:amz:auto:s3" --user "$R2_ACCESS_KEY_ID:$R2_SECRET_ACCESS_KEY" \
            -X DELETE "$R2_ENDPOINT/${R2_BUCKET:-wdns-downloads}/$1" >/dev/null || printf "%s\n" "$1"' sh > "$R2_DELETES.left"
    mv -f "$R2_DELETES.left" "$R2_DELETES"
    if [ -s "$R2_DELETES" ]; then
        LEFT="$(wc -l < "$R2_DELETES" | tr -d ' ')"
        echo "couldn't delete $LEFT old files from R2; see $R2_DELETES" >&2
        notify.sh "Couldn't delete $LEFT old download files from R2. They're still public; tomorrow's run tries again." || true
    fi
fi

YESTERDAY="$(date -u -d yesterday +%F)"
# One line per server that answered lookups, this one's and copies of the others'.
if USAGE="$(for f in "$WDNS_BUILD/usage.log" "$WDNS_BUILD"/pool/nodes/*/usage.log; do
        grep "^$YESTERDAY " "$f" 2>/dev/null | tail -1; done | awk -v day="$YESTERDAY" '
        { split($2, l, "="); split($3, d, "="); lookups += l[2]; devices += d[2]; n++ }
        END { if (n) printf "%s lookups=%d devices=%d%s\n", day, lookups, devices, (n > 1 ? " on " n " servers" : "") }')" && [ -n "$USAGE" ]; then
    notify.sh "Yesterday: ${USAGE#* }. Submitted: $(python3 -I -c 'import json, sys; s = json.load(open(sys.argv[1])); print(len(s["domains"]), "domains,", len(s["lists"]), "lists")' "$WDNS_BUILD/submissions.json" 2>/dev/null || echo none)." || true
fi
