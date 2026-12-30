#!/usr/bin/env bash
# Serves the released database (release.sh) on the local network, for
# Xcode-installed iOS builds (they skip Apple's relay and accept http):
#   :8080  PIRService: PIR lookups and Privacy Pass tokens (usecase skula.wDNS.url.filtering)
#   :8081  build/www: the manifest and each version's downloads
#   :8083  /submit, the domains and lists the app adds (submissions.py)
#   :8082  the OHTTP gateway Apple's relay talks to, in front of :8080 (test it
#          with ohttp-probe; development-signed apps skip the relay and use :8080)
# The access token devices register is in build/dev-token.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# Built by setup.sh, with the issuer-key patch.
PIRSERVICE="${PIRSERVICE:-$HERE/../.deps/pir-service-example/.build/release/PIRService}"
[ -f "$HERE/build/service-config.json" ] || { echo "nothing released yet: run release.sh <version>"; exit 1; }

python3 -I -m http.server 8081 --bind 0.0.0.0 --directory "$HERE/build/www" &
STATIC=$!

# The gateway. Its key comes from a seed so it survives restarts (automatic
# rotation would restart from key 0 and strand clients holding a later key).
# Every request arrives from Apple's relay, so there's no per-IP limit, and it
# forwards only to the public PIR host, rewritten to the local PIRService.
GATEWAY="${GATEWAY:-$HERE/../.deps/ohttp-gateway/target/release/ohttp-gateway}"
PIR_HOST="${WDNS_PIR_HOST:-pir.wdns.test}"
[ -s "$HERE/build/ohttp-seed" ] || (umask 077; openssl rand -hex 32 > "$HERE/build/ohttp-seed")
PORT=8082 BACKEND_URL=http://127.0.0.1:8080 \
    ALLOWED_TARGET_ORIGINS="$PIR_HOST" \
    TARGET_REWRITES="{\"$PIR_HOST\":{\"scheme\":\"http\",\"host\":\"127.0.0.1:8080\"}}" \
    RATE_LIMIT_BY_IP=false KEY_ROTATION_ENABLED=false CORS_ALLOWED_ORIGINS="" LOG_LEVEL=warn \
    SEED_SECRET_KEY="$(cat "$HERE/build/ohttp-seed")" "$GATEWAY" &
GATEWAY_PID=$!
# :8083, what the app adds to the database (/submit); build.sh reads it.
python3 -I "$HERE/submissions.py" serve "$HERE/build/submissions.json" "$HERE/build/dev-token" 8083 &
SUBMIT=$!
trap 'kill $STATIC $GATEWAY_PID $SUBMIT 2>/dev/null' EXIT
echo "PIR on http://$(hostname):8080, downloads on http://$(hostname):8081, release $(tail -1 "$HERE/build/releases.log" 2>/dev/null)"
# Issuer keys persist across restarts (see rotate-issuer-key.sh).
"$PIRSERVICE" --hostname 0.0.0.0 --port 8080 --issuer-keys "$HERE/build/issuer-keys" \
    --evaluation-keys "$HERE/build/evaluation-keys" "$HERE/build/service-config.json"
