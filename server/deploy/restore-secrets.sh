#!/usr/bin/env bash
# Restores a backup-secrets.sh backup: the issuer keys onto the host (for
# PIRService's user, owner-only), and .env and the user token here if they're
# missing. Run it on a new host before deploy.sh, or after losing this Mac.
#   restore-secrets.sh <host> <backup.tar.age>
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/../.."
HOST="${1:?usage: restore-secrets.sh <host> <backup.tar.age>}"
BACKUP="${2:?usage: restore-secrets.sh <host> <backup.tar.age>}"
SSH="${WDNS_SSH:-ssh root@$HOST}"
REMOTE="${WDNS_REMOTE:-/srv/wdns}"
HOSTED_DATA="${WDNS_HOSTED_DATA:-$REMOTE/hosted-data}"
KEY="$HOME/.config/wdns/age-key.txt"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
age -d -i "$KEY" "$BACKUP" | tar -C "$STAGE" -xf -

[ -f "$HERE/.env" ] || (umask 077; cp "$STAGE/env" "$HERE/.env"; echo "restored .env")
mkdir -p "$ROOT/server/pir/build"
[ -f "$ROOT/server/pir/build/dev-token" ] || (umask 077; cp "$STAGE/dev-token" "$ROOT/server/pir/build/dev-token"; echo "restored the user token")

tar -C "$STAGE/issuer-keys" -cf - . | $SSH "mkdir -p '$REMOTE/data/issuer-keys' && tar -C '$REMOTE/data/issuer-keys' -xf - \
    && chown -R ${WDNS_OWNER:-10001:10001} '$REMOTE/data/issuer-keys' && chmod 700 '$REMOTE/data/issuer-keys' \
    && chmod 600 '$REMOTE/data/issuer-keys'/*.pem"
echo "restored $(ls "$STAGE/issuer-keys" | wc -l | tr -d ' ') issuer keys on $HOST"

# pir-layout and submissions.json, where the host doesn't have them yet.
for f in pir-layout submissions.json; do
    [ -f "$STAGE/$f" ] || continue
    if $SSH "[ -e '$REMOTE/data/$f' ]"; then continue; fi
    mode=644; [ "$f" = submissions.json ] && mode=600
    $SSH "mkdir -p '$REMOTE/data' && cat > '$REMOTE/data/$f' && chown ${WDNS_OWNER:-10001:10001} '$REMOTE/data/$f' && chmod $mode '$REMOTE/data/$f'" < "$STAGE/$f"
    echo "restored $f on $HOST"
done

# wDNS Everywhere SQLite profiles DB (run before starting wdns-hosted on a new host).
if [ -s "$STAGE/profiles.db" ] && ! $SSH "[ -e '$HOSTED_DATA/profiles.db' ]"; then
    $SSH "mkdir -p '$HOSTED_DATA' && rm -f '$HOSTED_DATA/profiles.db-wal' '$HOSTED_DATA/profiles.db-shm' \
        && cat > '$HOSTED_DATA/profiles.db.tmp' && chown ${WDNS_OWNER:-10001:10001} '$HOSTED_DATA/profiles.db.tmp' \
        && chmod 600 '$HOSTED_DATA/profiles.db.tmp' && mv -f '$HOSTED_DATA/profiles.db.tmp' '$HOSTED_DATA/profiles.db'" < "$STAGE/profiles.db"
    echo "restored hosted profiles.db on $HOST"
fi
