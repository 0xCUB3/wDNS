#!/usr/bin/env bash
# Runs in the ops container every night: reuses fresh copies (<18h) from
# SHARED_CATALOG_CACHE when mounted, downloads missing/stale lists in parallel,
# builds multi.bin with wdns, and reloads wdns-hosted on SIGHUP.
#   update-lists.sh
set -euo pipefail
CATALOG="${WDNS_CATALOG:-/opt/wdns/dns-lists.json}"
DATA_DIR="${DATA_DIR:-/data}"
CACHE="$DATA_DIR/lists"
SHARED="${SHARED_CATALOG_CACHE:-}"
HEALTH_URL="${WDNS_HEALTH_URL:-http://127.0.0.1:8080/health}"
on_exit() {
    if [ "$?" -ne 0 ] && [ -n "${NTFY_TOPIC:-}" ]; then
        curl -sf -H "Title: wDNS Everywhere" -d "List update failed; the previous multi.bin is still served." "https://ntfy.sh/$NTFY_TOPIC" >/dev/null || true
    fi
}
trap on_exit EXIT
mkdir -p "$CACHE"

# Parse catalog fully before fetching; pool.map preserves bit order for wdns multi.
LIST_PATHS="$(python3 -I - "$CATALOG" "$CACHE" "$SHARED" <<'PY'
import concurrent.futures, gzip, json, os, shutil, sys, threading, time, urllib.error, urllib.request
catalog, cache, shared = sys.argv[1:4]
now, max_age = time.time(), 18 * 3600

def write_atomic(dst, src=None, data=None):
    tmp = f"{dst}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        if src is not None:
            shutil.copyfile(src, tmp)
        else:
            with open(tmp, "wb") as f:
                f.write(data)
        os.replace(tmp, dst)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise

def read_meta(path):
    try:
        with open(path, "r") as f:
            return json.load(f)
    except Exception:
        return {}

def download(url, meta=None):
    headers = {"User-Agent": "wDNS-hosted", "Accept-Encoding": "gzip"}
    if meta:
        if meta.get("etag"):
            headers["If-None-Match"] = meta["etag"]
        if meta.get("last_modified"):
            headers["If-Modified-Since"] = meta["last_modified"]
    req = urllib.request.Request(url, headers=headers)
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                body = r.read()
                if r.headers.get("Content-Encoding", "").lower() == "gzip":
                    body = gzip.decompress(body)
                next_meta = {
                    "url": url,
                    "etag": r.headers.get("ETag"),
                    "last_modified": r.headers.get("Last-Modified"),
                }
            if not body:
                raise ValueError("empty body")
            return body, next_meta
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return None, meta or {}
            if attempt == 2:
                raise
            time.sleep(2 ** (attempt + 1))
        except Exception:
            if attempt == 2:
                raise
            time.sleep(2 ** (attempt + 1))

def fetch(entry):
    id = entry["id"]
    urls = [entry["url"]] + list(entry.get("mirrors") or [])
    dst = os.path.join(cache, f"{id}.txt")
    meta_path = os.path.join(cache, f"{id}.meta.json")
    src = os.path.join(shared, f"{id}.txt") if shared else ""
    if src and os.path.isfile(src) and os.path.getsize(src) > 0 and now - os.path.getmtime(src) < max_age:
        write_atomic(dst, src=src)
        return dst
    have_cache = os.path.isfile(dst) and os.path.getsize(dst) > 0
    saved_meta = read_meta(meta_path) if have_cache else None
    body = None
    next_meta = None
    last_err = None
    for url in urls:
        meta = saved_meta if (saved_meta and saved_meta.get("url") == url) else None
        try:
            body, next_meta = download(url, meta)
            last_err = None
            break
        except Exception as e:
            last_err = e
            if len(urls) > 1:
                print(f"update-lists: {id}: mirror failed ({e}), trying next", file=sys.stderr)
    if last_err is not None:
        if have_cache:
            print(f"update-lists: {id}: {last_err}, using cached copy", file=sys.stderr)
            return dst
        raise RuntimeError(f"update-lists: {id}: {last_err}, and no cached copy") from last_err
    if body is None and have_cache:
        os.utime(dst, None)
        return dst
    if body is None:
        body, next_meta = download(urls[0], None)
    write_atomic(dst, data=body)
    write_atomic(meta_path, data=json.dumps(next_meta).encode())
    return dst

lists = json.load(open(catalog))["lists"]
with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
    for path in pool.map(fetch, lists):
        print(path)
PY
)"
files=()
while IFS= read -r p; do
    [ -n "$p" ] && files+=("$p")
done <<< "$LIST_PATHS"
[ "${#files[@]}" -gt 0 ] || { echo "update-lists: catalog produced no lists" >&2; exit 1; }

HASH_FILE="$DATA_DIR/multi.inputs.sha256"
INPUT_HASH="$(python3 -I - "${files[@]}" <<'PY'
import hashlib, sys
h = hashlib.sha256()
for p in sys.argv[1:]:
    h.update(p.encode() + b"\0")
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
print(h.hexdigest())
PY
)"
if [ -f "$DATA_DIR/multi.bin" ] && [ -f "$HASH_FILE" ] && [ "$(cat "$HASH_FILE")" = "$INPUT_HASH" ]; then
    exit 0
fi

wdns multi "$DATA_DIR/multi.bin.new" "${files[@]}" >/dev/null
rm -f "$HASH_FILE"
mv -f "$DATA_DIR/multi.bin.new" "$DATA_DIR/multi.bin"

parse_health() {
    python3 -I -c 'import json, sys
d = json.loads(sys.argv[1])
ok = d.get("ok") is True and type(d.get("lists")) is int and d["lists"] > 0
gen = d.get("index_generation")
if not ok or type(gen) is not int: sys.exit(1)
print(gen)' "$1" 2>/dev/null
}

PREV_GEN=""
if HEALTH="$(curl -sf --max-time 3 "$HEALTH_URL" 2>/dev/null)"; then
    PREV_GEN="$(parse_health "$HEALTH" || true)"
fi
# Index-only reload via SIGUSR1 so nightly updates never reset replica profile sync epochs.
pkill -USR1 -x wdns-hosted
if [ -n "$PREV_GEN" ] || [ -n "${WDNS_HEALTH_URL:-}" ]; then
    for _ in $(seq 1 30); do
        if HEALTH="$(curl -sf --max-time 3 "$HEALTH_URL" 2>/dev/null)" && GEN="$(parse_health "$HEALTH")"; then
            if [ -z "$PREV_GEN" ] || [ "$GEN" -gt "$PREV_GEN" ]; then
                # Only commit the skip hash when we proved the generation actually advanced.
                if [ -n "$PREV_GEN" ] && [ "$GEN" -gt "$PREV_GEN" ]; then
                    printf '%s\n' "$INPUT_HASH" > "$HASH_FILE.tmp" && mv -f "$HASH_FILE.tmp" "$HASH_FILE"
                fi
                exit 0
            fi
        fi
        sleep 1
    done
    echo "update-lists: $HEALTH_URL did not report lists > 0 and a new generation after SIGUSR1" >&2
    exit 1
fi
