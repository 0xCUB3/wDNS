#!/usr/bin/env bash
# Backs up what the backend can't rebuild, encrypted with age, to iCloud
# Drive (WDNS_BACKUPS to change it): the issuer keys from the host, and from
# here .env (the gateway seed, the R2 key, the ntfy topic) and the app's user
# token. deploy.sh runs it after every deploy.
#   backup-secrets.sh <host>
#
# Losing the issuer keys only costs a few failed lookups (devices fetch new
# tokens); losing the gateway seed changes the gateway's key. The age key
# that decrypts the backups is ~/.config/wdns/age-key.txt: keep a copy in a
# password manager, since a backup is useless without it.
# Backups older than WDNS_BACKUP_DAYS (30) are deleted after each new one,
# except every host's newest.
# Restore with restore-secrets.sh.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/../.."
HOST="${1:?usage: backup-secrets.sh <host>}"
SSH="${WDNS_SSH:-ssh root@$HOST}"
REMOTE="${WDNS_REMOTE:-/srv/wdns}"
HOSTED_DATA="${WDNS_HOSTED_DATA:-$REMOTE/hosted-data}"
KEY="$HOME/.config/wdns/age-key.txt"
BACKUPS="${WDNS_BACKUPS:-$HOME/Library/Mobile Documents/com~apple~CloudDocs/wDNS backups}"

if [ ! -f "$KEY" ]; then
    mkdir -p "$(dirname "$KEY")"
    (umask 077; age-keygen -o "$KEY" 2>/dev/null)
    echo "made $KEY: save a copy in your password manager"
fi
mkdir -p "$BACKUPS"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/issuer-keys"
$SSH "tar -C '$REMOTE/data/issuer-keys' -cf - ." | tar -C "$STAGE/issuer-keys" -xf -
# State the host builds up that a new host can't rebuild; absent ones are skipped.
$SSH "cd '$REMOTE/data' && tar -cf - pir-layout submissions.json 2>/dev/null || true" | tar -C "$STAGE" -xf -
# Online WAL-safe SQLite snapshot of wDNS Everywhere profiles (if present).
if $SSH "[ -f '$HOSTED_DATA/profiles.db' ]"; then
    $SSH "python3 -I - '$HOSTED_DATA/profiles.db' <<'PY'
import os, sqlite3, sys, tempfile
src_path = sys.argv[1]
fd, tmp = tempfile.mkstemp(prefix='wdns-profiles-backup-', suffix='.db')
os.close(fd)
try:
    with sqlite3.connect(src_path, timeout=15) as src, sqlite3.connect(tmp) as dst:
        src.backup(dst)
    with open(tmp, 'rb') as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            sys.stdout.buffer.write(chunk)
finally:
    try:
        os.unlink(tmp)
    except OSError:
        pass
PY" > "$STAGE/profiles.db"
    chmod 600 "$STAGE/profiles.db"
fi
cp "$HERE/.env" "$STAGE/env"
cp "$ROOT/server/pir/build/dev-token" "$STAGE/dev-token"

OUT="$BACKUPS/$HOST-$(date -u +%Y%m%dT%H%M%SZ).tar.age"
# Named .tar.age only once it's whole, so a failed one never counts as the newest.
trap 'rm -rf "$STAGE" "$OUT.partial"' EXIT
tar -C "$STAGE" -cf - . | age -r "$(age-keygen -y "$KEY")" -o "$OUT.partial"
mv -f "$OUT.partial" "$OUT"
DB_NOTE=""
[ -s "$STAGE/profiles.db" ] && DB_NOTE=", profiles.db"
echo "backed up $(ls "$STAGE/issuer-keys" | wc -l | tr -d ' ') issuer keys, .env$DB_NOTE to $OUT"

# By the time in the name: iCloud can change a file's own. They hold what users
# added (submissions.json) and wDNS Everywhere profiles, so they can't stay forever.
DAYS="${WDNS_BACKUP_DAYS:-30}"
CUTOFF="$(date -u -v-"$DAYS"d +%Y%m%dT%H%M%SZ 2>/dev/null || date -u -d "$DAYS days ago" +%Y%m%dT%H%M%SZ)"
STAMP='[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z'
PRUNED=0
for f in "$BACKUPS"/*-$STAMP.tar.age; do
    [ -f "$f" ] || continue
    name="${f%.tar.age}"; host="${name%-*}"; stamp="${name##*-}"
    [[ "$stamp" < "$CUTOFF" ]] || continue
    newest="$(printf '%s\n' "$host"-$STAMP.tar.age | LC_ALL=C sort | tail -1)"
    [ "$f" = "$newest" ] && continue
    rm -f "$f"
    PRUNED=$((PRUNED + 1))
done
[ "$PRUNED" -eq 0 ] || echo "deleted $PRUNED backups older than $DAYS days"
