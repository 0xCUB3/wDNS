#!/usr/bin/env bash
# Adds a new Privacy Pass issuer key, removes keys that stopped issuing more
# than 8 days ago, and tells PIRService to reload (SIGHUP).
#
# Devices hold tokens for up to a week (iOS 27), and each token names its key;
# a key has to keep verifying for at least a week after the next key replaced
# it. Keys sort by name, oldest first; the newest issues.
# With PIR servers added by autoscale.py, a token must not name a key they
# don't have yet. The new key then waits as <name>.pem.pending, and
# autoscale.py makes it a .pem once every server has its public half.
# KEY_OWNER (uid:gid) hands new keys to the server's user, for a server in a
# container run by a root cron job.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
KEYS="${1:-$HERE/build/issuer-keys}"
KEEP_SECONDS=$((8 * 24 * 3600))
mkdir -p "$KEYS"
umask 077
POOL_NODES="$(dirname "$KEYS")/pool/pir-nodes"
for f in "$KEYS"/*.pem.pending; do
    [ -e "$f" ] || continue
    if [ -s "$POOL_NODES" ]; then
        echo "$(basename "$f") still waits for the other PIR servers; not rotating" >&2
        exit 1
    fi
    mv "$f" "${f%.pending}"
    echo "added $(basename "${f%.pending}"), which waited for servers that are gone"
done
# The 1-byte token key ID a key's tokens carry: the last byte of sha256(SPKI DER).
key_id() { openssl pkey -in "$1" -pubout -outform DER | openssl dgst -sha256 -binary | tail -c 1 | od -An -tu1 | tr -d '[:space:]'; }
TAKEN=$(for f in "$KEYS"/*.pem; do if [ -e "$f" ]; then key_id "$f"; fi; done)

NEW="$KEYS/$(date -u +%Y-%m-%dT%H-%M-%SZ).pem"
[ ! -e "$NEW" ] || { echo "key $(basename "$NEW") already exists; wait a second and retry" >&2; exit 1; }
TMP="$NEW.$$.tmp"
trap 'rm -f "${TMP:-}"' EXIT
# Written under another name first: a reload mid-write would read half a key.
# A key whose token key ID collides with a kept one is generated again.
for try in 1 2 3 4 5 6 7 8 9 10; do
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$TMP" 2>/dev/null
    grep -qx "$(key_id "$TMP")" <<<"$TAKEN" || break
    rm -f "$TMP"
    [ "$try" = 10 ] && { echo "10 new keys in a row had a token key ID in use; not rotating" >&2; exit 1; }
done
[ -n "${KEY_OWNER:-}" ] && chown "$KEY_OWNER" "$TMP"
if [ -s "$POOL_NODES" ]; then
    mv "$TMP" "$NEW.pending"
    TMP=""
    echo "added $(basename "$NEW"), which issues once the other PIR servers have it"
else
    mv "$TMP" "$NEW"
    TMP=""
    echo "added $(basename "$NEW")"
fi

# When a key was added, from its name (2026-11-07T23-21-09Z.pem): file
# times change with copies and restores, and stat differs between systems.
added() {
    local name; name=$(basename "$1" .pem)
    python3 -I -c 'import sys, datetime; print(int(datetime.datetime.strptime(sys.argv[1], "%Y-%m-%dT%H-%M-%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()))' "$name"
}

# A key stopped issuing when its successor was added; drop it once that's
# longer ago than KEEP_SECONDS.
NOW=$(date +%s)
# Match Swift's byte-order sort regardless of host locale.
KEYFILES=()
for f in "$KEYS"/*.pem; do
    [ -e "$f" ] && KEYFILES+=("$f")
done
if [ "${#KEYFILES[@]}" -gt 1 ]; then
    SORTED=()
    while IFS= read -r f; do SORTED+=("$f"); done < <(printf '%s\n' "${KEYFILES[@]}" | LC_ALL=C sort)
    KEYFILES=("${SORTED[@]}")
fi
for ((i = 0; i + 1 < ${#KEYFILES[@]}; i++)); do
    successor_added=$(added "${KEYFILES[$((i + 1))]}")
    if (( NOW - successor_added > KEEP_SECONDS )); then
        rm "${KEYFILES[$i]}"
        echo "removed $(basename "${KEYFILES[$i]}")"
    fi
done

pkill -HUP -f "PIRService .*--issuer-keys" && echo "PIRService reloaded" || echo "PIRService isn't running"
