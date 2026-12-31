#!/usr/bin/env bash
# Builds the iOS URL filter database from every list in catalog/dns-lists.json
# into server/pir/build/<version>/:
#   lists-src/<id>.txt   the lists as downloaded, and what iPhones added
#                        (submitted.txt, url-<hash>.txt; submissions.py)
#   superset.txt         every key in the database; not published
#   input.binpb          keyword rows for PIRProcessDatabase
#   url-<shard>.bin/.params.txtpb   the processed PIR database
#   public/: superset.txt.gz, lists/<id>.txt.gz, manifest.json   what devices download
# Needs PIRProcessDatabase (server/.deps/swift-homomorphic-encryption).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$HERE/../.."
# On the server (server/deploy) the tools are on PATH, builds go to /data
# (WDNS_BUILD) and the catalog is copied beside the scripts (WDNS_CATALOG).
VERSION="${1:-$(date -u +%Y%m%d%H%M)}"
OUT="${WDNS_BUILD:-$HERE/build}/$VERSION"
CATALOG="${WDNS_CATALOG:-$ROOT/catalog/dns-lists.json}"
PIRPROCESS="${PIRPROCESS:-$(command -v PIRProcessDatabase || echo "$ROOT/server/.deps/swift-homomorphic-encryption/.build/release/PIRProcessDatabase")}"
mkdir -p "$OUT/lists-src"

# Lists are fetched in parallel; a list that can't be fetched after 3 tries
# is the last good copy (catalog-cache), so one bad host doesn't stop the night.
CACHE="${WDNS_CATALOG_CACHE:-$(dirname "$OUT")/catalog-cache}"
python3 -I - "$CATALOG" "$OUT/lists-src" "$CACHE" <<'PY'
import concurrent.futures, gzip, json, os, sys, time, urllib.error, urllib.request
catalog, out, cache = sys.argv[1:4]
os.makedirs(cache, exist_ok=True)

def write_atomic(path, data):
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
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
    headers = {"User-Agent": "wDNS-build", "Accept-Encoding": "gzip"}
    if meta:
        if meta.get("etag"):
            headers["If-None-Match"] = meta["etag"]
        if meta.get("last_modified"):
            headers["If-Modified-Since"] = meta["last_modified"]
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=120) as r:
        body = r.read()
        if r.headers.get("Content-Encoding", "").lower() == "gzip":
            body = gzip.decompress(body)
        next_meta = {
            "url": url,
            "etag": r.headers.get("ETag"),
            "last_modified": r.headers.get("Last-Modified"),
        }
    return body, next_meta

def download_with_retries(url, meta=None):
    for attempt in range(3):  # 3 tries, 2 s and then 4 s apart
        try:
            return download(url, meta)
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

def fetch(l):
    path = f"{cache}/{l['id']}.txt"
    meta_path = f"{cache}/{l['id']}.meta.json"
    have_cache = os.path.isfile(path) and os.path.getsize(path) > 0
    saved_meta = read_meta(meta_path) if have_cache else None
    urls = [l["url"]] + list(l.get("mirrors") or [])
    body = None
    next_meta = None
    last_err = None
    for url in urls:
        meta = saved_meta if (saved_meta and saved_meta.get("url") == url) else None
        try:
            body, next_meta = download_with_retries(url, meta)
            last_err = None
            break
        except Exception as e:
            last_err = e
            if len(urls) > 1:
                print(f"warning: {l['id']}: mirror failed ({e}); trying next", file=sys.stderr)
    if last_err is not None:
        if not have_cache:
            raise RuntimeError(f"{l['id']}: {last_err}, and no cached copy") from last_err
        print(f"warning: {l['id']}: {last_err}; using the cached copy", file=sys.stderr)
        with open(path, "rb") as f:
            body = f.read()
    else:
        if body is None and have_cache:
            os.utime(path, None)
            with open(path, "rb") as f:
                body = f.read()
        else:
            if body is None:
                body, next_meta = download_with_retries(urls[0], None)
            write_atomic(path, body)
            write_atomic(meta_path, json.dumps(next_meta).encode())
    write_atomic(f"{out}/{l['id']}.txt", body)
    return l["id"]

with open(catalog) as f:
    lists = json.load(f)["lists"]
with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
    for id in pool.map(fetch, lists):
        print("fetched", id)

# Copies of lists the catalog no longer has.
keep = {l["id"] + ext for l in lists for ext in (".txt", ".meta.json")}
for name in os.listdir(cache):
    if name.endswith((".txt", ".meta.json")) and name not in keep:
        os.remove(f"{cache}/{name}")
PY

# What iPhones added (submissions.py serve keeps them in WDNS_SUBMISSIONS).
SUBMISSIONS="${WDNS_SUBMISSIONS:-${WDNS_BUILD:-$HERE/build}/submissions.json}"
[ -f "$SUBMISSIONS" ] && python3 -I "$HERE/submissions.py" collect "$SUBMISSIONS" "$OUT/lists-src" "$(dirname "$SUBMISSIONS")/submitted-lists"

if command -v wdns >/dev/null; then WDNS=(wdns); else WDNS=(cargo run -q --release --manifest-path "$ROOT/core/Cargo.toml" --bin wdns --); fi

# Stage 1 (+ optional monthly Stage 2 crawl TSV) URL-path compilation for iOS.
URL_CATALOG="${WDNS_URL_CATALOG:-$(dirname "$CATALOG")/url-lists.json}"
URL_CURATED="${WDNS_URL_CURATED:-$(dirname "$CATALOG")/url-paths-curated.txt}"
URL_EXCEPTIONS="${WDNS_URL_EXCEPTIONS:-$(dirname "$CATALOG")/path-exceptions.txt}"
URL_CRAWL="${WDNS_URL_CRAWL:-$(dirname "$OUT")/crawl-observations.tsv}"
if [ -f "$URL_CATALOG" ] && [ -f "$HERE/compile-urls.py" ]; then
    python3 -I "$HERE/compile-urls.py" stage1 "$OUT/lists-src/url-paths.txt" \
        --url-catalog "$URL_CATALOG" \
        --curated "$URL_CURATED" \
        --exceptions "$URL_EXCEPTIONS" \
        --cache "$(dirname "$OUT")/url-sources-cache" \
        --crawl-tsv "$URL_CRAWL" \
        --report "$OUT/url-compile-report.json" \
        --wdns "${WDNS[*]}" >/dev/null
    echo "compiled url-paths ($(wc -l < "$OUT/lists-src/url-paths.txt" | tr -d ' ') keys)"
fi

"${WDNS[@]}" pir --binpb "$OUT" "$OUT"/lists-src/*.txt > /dev/null

# A fixed layout (shards, cuckoo buckets per shard, bucket size) gives every
# night's database the same PIR parameters, so the same config id: devices
# keep querying with the parameters they have, and PIRService holds one
# database. Lookups cost the same as with a table sized to fit (32.8 ms on
# an M4 Pro either way). The layout is kept in pir-layout beside the builds;
# the first one is sized from the keys (devices on 27.3 reject a shard count
# that isn't a power of two; about 50,000 keys a shard, 80 a bucket: room for
# about 15% more, and more buckets cost CPU, 6% at 70 a bucket). When
# the lists outgrow it, the buckets grow by a quarter: a new config id once,
# which devices pick up while release.sh keeps the old database served.
LAYOUT="$(dirname "$OUT")/pir-layout"
KEYS=$(wc -l < "$OUT/superset.txt" | tr -d ' ')
if [ -s "$LAYOUT" ]; then
    read -r SHARDS BUCKETS < "$LAYOUT"
else
    # maxSerializedBucketSize = 1280 still packs floor(2560 / 1280) = 2 buckets
    # per RLWE plaintext (zero extra RAM, CPU, eval key, or wire bytes) while
    # raising bucket capacity from 92 to 116 keys (+26% free headroom).
    SHARDS=1; while [ $((SHARDS * 50000)) -lt "$KEYS" ]; do SHARDS=$((SHARDS * 2)); done
    BUCKETS=$(( (KEYS / SHARDS / 100 + 63) / 64 * 64 ))
    [ "$BUCKETS" -lt 64 ] && BUCKETS=64
fi
# wdns-1: 64-shard build takes 37s; 5 trials took 240s. 1 trial per shard
# still validates every shard and catches near-full expandCiphertext failures,
# followed by release.sh's live canary.
# hybridCompression: iOS 27.3 uses each evaluation key once, so its size is
# most of what a lookup uploads. 255 KB instead of 596 for the same CPU.
for attempt in 1 2 3 4 5 6; do
    cat > "$OUT/url-config.json" <<JSON
{
  "inputDatabase": "$OUT/input.binpb",
  "outputDatabase": "$OUT/url-SHARD_ID.bin",
  "outputPirParameters": "$OUT/url-SHARD_ID.params.txtpb",
  "rlweParameters": "n_4096_logq_27_28_28_logt_5",
  "sharding": { "shardCount": $SHARDS },
  "cuckooTableArguments": {
    "bucketCount": { "fixedSize": { "bucketCount": $BUCKETS } },
    "hashFunctionCount": 2, "maxEvictionCount": 100, "maxSerializedBucketSize": 1280
  },
  "keyCompression": "hybridCompression",
  "trialsPerShard": 1,
  "databaseType": "keyword"
}
JSON
    rm -f "$OUT"/url-*.bin "$OUT"/url-*.params.txtpb
    "$PIRPROCESS" "$OUT/url-config.json" > "$OUT/process.log" 2>&1 && break
    # Full shards fail to build, or nearly full ones crash validating
    # (a precondition in expandCiphertext; 99.8% on Nov 19, 2026).
    FULLEST=$(grep -o "loadFactor: [0-9.]*" "$OUT/process.log" | cut -d' ' -f2 | sort -n | tail -1 || true)
    grep -q "Failed to construct Cuckoo table" "$OUT/process.log" || awk "BEGIN { exit !(${FULLEST:-0} >= 0.97) }" \
        || { tail -5 "$OUT/process.log"; exit 1; }
    if [ "$attempt" = 6 ]; then
        echo "the PIR layout still fails after 6 tries (last: $BUCKETS buckets a shard); see $OUT/process.log" >&2
        tail -5 "$OUT/process.log"; exit 1
    fi
    BUCKETS=$(( (BUCKETS * 5 / 4 + 63) / 64 * 64 ))
    echo "the lists outgrew the PIR layout; $BUCKETS buckets a shard (a new config id)" >&2
    command -v notify.sh >/dev/null && notify.sh "The lists outgrew the PIR layout: $BUCKETS buckets a shard from tonight, a new config id." || true
done
printf '%s %s\n' "$SHARDS" "$BUCKETS" > "$LAYOUT.$$.tmp"
mv -f "$LAYOUT.$$.tmp" "$LAYOUT"

# What devices download, and nothing else, goes in public/. No file name in
# the gzip header (-n): the app strips a fixed 10-byte header and inflates.
# superset.txt (every key in the PIR shards) and lists/submitted.txt stay here:
# submissions.py publish decides which of the additions are public.
mkdir -p "$OUT/public/lists"
PUBLIC_IDS="$(python3 -I "$HERE/submissions.py" publish "$OUT" "$VERSION")"
{
    printf '%s\0%s\0' "$OUT/public-superset.txt" "$OUT/public/superset.txt.gz"
    while IFS= read -r id; do
        printf '%s\0%s\0' "$OUT/lists/$id.txt" "$OUT/public/lists/$id.txt.gz"
    done <<<"$PUBLIC_IDS"
} | xargs -0 -n 2 -P "$(getconf _NPROCESSORS_ONLN)" sh -c 'gzip -6 -n -c "$1" > "$2"' sh \
    || { echo "gzip failed" >&2; exit 1; }
rm -f "$OUT/public-superset.txt"
echo "$OUT"
