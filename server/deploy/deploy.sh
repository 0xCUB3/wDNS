#!/usr/bin/env bash
# Ships the backend to a host made by provision-hetzner.sh and starts it.
# Images are built here and copied over (docker save | docker load), so the
# host never needs the source. Secrets stay out of the images: .env is copied
# into /srv/wdns, and PIRService makes its first issuer key on the host.
#   deploy.sh <host> <database-version>
# The database version is a directory built by server/pir/build.sh.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/../.."
HOST="${1:?usage: deploy.sh <host> <database-version>}"
VERSION="${2:?usage: deploy.sh <host> <database-version>}"
DB="$ROOT/server/pir/build/$VERSION"
SSH="ssh root@$HOST"
# The use case and the rest of the settings come from .env.
[ -f "$HERE/.env" ] || { echo "make $HERE/.env from env.example first"; exit 1; }
set -a; . "$HERE/.env"; set +a
[ -f "$DB/url-0.bin" ] || { echo "no database $VERSION"; exit 1; }

PLATFORM="linux/$($SSH uname -m | sed 's/aarch64/arm64/; s/x86_64/amd64/')"
for image in pir gateway caddy hosted; do
    docker image inspect "wdns-$image" --format '{{.Os}}/{{.Architecture}}' | grep -qx "$PLATFORM" \
        || { echo "wdns-$image isn't built for $PLATFORM"; exit 1; }
done
docker save wdns-pir wdns-gateway wdns-caddy wdns-hosted | gzip | $SSH 'gunzip | docker load'
# A list parser put there since the last deploy would
# otherwise keep winning over the new image's.
$SSH 'rm -f /srv/wdns/bin/wdns'

$SSH 'mkdir -p /srv/wdns/pool'
rsync -a "$HERE/compose.yaml" "$HERE/compose.pool.yaml" "$HERE/Caddyfile" "$HERE/.env" "root@$HOST:/srv/wdns/"
rsync -a "$HERE/nightly.sh" "$HERE/check.sh" "$HERE/notify.sh" "$HERE/autoscale.py" "$HERE/pool" \
    "$HERE/hosted/update-lists.sh" "$HERE/hosted/check-hosted.sh" \
    "$ROOT/server/pir/build.sh" "$ROOT/server/pir/release.sh" "$ROOT/server/pir/submissions.py" "$ROOT/server/pir/storekit_jws.py" "$ROOT/server/pir/AppleRootCA-G3.pem" "$ROOT/server/pir/compile-urls.py" "$ROOT/server/pir/rotate-issuer-key.sh" \
    "$ROOT/catalog/dns-lists.json" "$ROOT/catalog/url-lists.json" "$ROOT/catalog/url-paths-curated.txt" "$ROOT/catalog/path-exceptions.txt" "root@$HOST:/srv/wdns/bin/"
rsync -a "$DB/" "root@$HOST:/srv/wdns/data/$VERSION/" \
    --include='url-*.bin' --include='url-*.params.txtpb' --include='superset.txt' \
    --include='public/***' --exclude='*'
# The user token the app ships with, for the canary and the checks.
rsync -a "$ROOT/server/pir/build/dev-token" "root@$HOST:/srv/wdns/data/dev-token"
# macOS's rsync can't set owners; the data belongs to the unprivileged service user.
$SSH "mkdir -p /srv/wdns/hosted-data /srv/wdns/hosted-certs /srv/wdns/catalog-cache && chmod 600 /srv/wdns/data/dev-token && chown -R 10001:10001 /srv/wdns/data /srv/wdns/hosted-data /srv/wdns/catalog-cache"

# PIRService needs a database to start; the first deploy writes one, and
# release.sh below makes it the release either way.
SHARDS=$(ls "$DB"/url-*.bin | wc -l | tr -d ' ')
$SSH "[ -f /srv/wdns/data/service-config.json ] || { cat > /srv/wdns/data/service-config.json && chown 10001:10001 /srv/wdns/data/service-config.json; }" <<JSON
{
  "tokens": ["$(cat "$ROOT/server/pir/build/dev-token")"],
  "usecases": [
    { "fileStem": "/data/$VERSION/url", "shardCount": $SHARDS, "name": "${WDNS_USECASE:-skula.wDNS.url.filtering}" }
  ]
}
JSON
# rsync replaces the Caddyfile with a new file; a running Caddy keeps the
# one it mounted (a reload sees no change), so restart it to mount the new one.
$SSH 'cd /srv/wdns && docker compose up -d && docker compose restart caddy && docker compose run --rm ops sh -c "
    for i in \$(seq 90); do curl -sf -o /dev/null http://pir:8080/.well-known/private-token-issuer-directory && exit 0; sleep 2; done; exit 1"'
# Ensure wdns-hosted has an initial multi-list index on fresh co-hosted deploys.
$SSH "cd /srv/wdns && [ -f /srv/wdns/hosted-data/multi.bin ] || docker compose run --rm hosted-ops update-lists.sh"
# Releases it: the PIR database, the canary, then the downloads on R2.
$SSH "cd /srv/wdns && docker compose run --rm ops release.sh $VERSION && docker compose ps"
# An encrypted copy of the secrets, now that the host has its issuer keys.
"$HERE/backup-secrets.sh" "$HOST"
