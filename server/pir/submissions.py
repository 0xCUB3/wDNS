#!/usr/bin/env python3
"""Domains and list URLs that iPhones add to the shared database.

The iOS filter blocks a name only when it is in the server's database, so a
domain or list a user adds has to reach the server. The app sends what it
has added; the nightly build (build.sh) puts it in the database; the phone
puts only its own additions in its filter, so one user's additions never
block anything for another.

    submissions.py serve <store.json> <token-file> <port>
        POST /submit {"domains": [...], "lists": [...]} with proof of a plan
        in X-App-Store-JWS (storekit_jws.py) or the app's access token. Keeps
        each entry with the time it was last sent, and nothing else: no
        address, no device, no purchase. The app sends its additions again
        whenever it builds its filter, so entries no one sends for
        EXPIRE_DAYS drop out. GET /health answers {"ok": true}.
        WDNS_SUBMIT_REQUIRE_JWS=1 stops accepting the access token (0).
        WDNS_SUBMIT_ALLOW_SANDBOX=0 refuses TestFlight purchases (1).
        WDNS_SUBMIT_BUNDLE_ID is the app's bundle ID (skula.wDNS).
    submissions.py collect <store.json> <lists-dir> <cache-dir>
        For build.sh: drops expired entries, writes the domains to
        <lists-dir>/submitted.txt and each list to <lists-dir>/<list_id>.txt,
        fetched over https from public addresses only, at most MAX_LIST_BYTES.
        A list that fails to download keeps its last good copy.
    submissions.py publish <build-dir> <version>
        For build.sh, after `wdns pir`: writes what anyone can download,
        public-superset.txt and public/manifest.json, and prints the ids of
        the lists to publish. superset.txt has every key and stays on the
        server. Today's apps block an added site or list only once it's in
        the public files, so additions are in them, except sites that look
        private (looks_private). With WDNS_PUBLISH_SUBMISSIONS=0 no addition
        is, for when every app in use can do without.

Nothing here logs what was added: a list is named by its list_id.
"""
import concurrent.futures, contextlib, fcntl, hashlib, heapq, hmac, http.client, http.server, importlib.util, ipaddress, json, math, os, re, shutil, socket, socketserver, ssl, sys, threading, time, urllib.parse

EXPIRE_DAYS = 30
MAX_DOMAINS = 100_000          # in the store
MAX_LISTS = 500
MAX_PER_REQUEST = 1_000        # domains per request
MAX_LISTS_PER_REQUEST = 50
MAX_BODY_BYTES = 256 * 1024
MAX_CONCURRENT_SUBMITS = 16
SUBSCRIBER_REQUESTS = 30       # per subscription and window, as Caddy allows an address
SUBSCRIBER_WINDOW_SECONDS = 3600
HERE = os.path.dirname(os.path.abspath(__file__))
APPLE_ROOT = os.path.join(HERE, "AppleRootCA-G3.pem")
PLAN_IDS = frozenset({  # Plan.ID in app/Shared/Plan.swift
    "skula.wDNS.plan.monthly", "skula.wDNS.plan.yearly",
    "skula.wDNS.plan.family.monthly", "skula.wDNS.plan.family.yearly",
    "skula.wDNS.plan.lifetime",
})
MAX_LIST_BYTES = 20 * 1024 * 1024
MAX_TOTAL_LIST_BYTES = 200 * 1024 * 1024
FETCH_DEADLINE_SECONDS = 30
MAX_PATH_SEGMENTS = 4
MAX_KEY_LEN = 256
# \Z (not $) so a trailing newline can never slip into submitted.txt.
DOMAIN = re.compile(r"^(?=.{4,253}\Z)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}\Z")
PATH_SEG = re.compile(r"^[a-z0-9._~%!$&'()+,\-;:=@]+\Z")
# Names only a home or company network answers for.
PRIVATE_SUFFIXES = (".local", ".internal", ".intranet", ".private", ".lan", ".home", ".corp", ".localhost", ".localdomain", ".home.arpa")
EMAIL = re.compile(r"[^/@]+(@|%40)[^/@]+\.[a-z]{2,}")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ALNUM_RUN = re.compile(r"[a-z0-9]{20,}")
CUSTOM_LIST_ID = re.compile(r"url-[0-9a-f]{16}\Z")  # not "url-paths", a catalog list
_thread_lock = threading.Lock()


class FetchError(ValueError):
    """A failed download whose message names no host or URL, so it can be logged."""


def failure(e) -> str:
    """What to log for an exception: other messages can quote the URL or host."""
    return str(e) if isinstance(e, FetchError) else type(e).__name__


def list_id(url: str) -> str:
    """The id a list URL gets in the manifest; the app computes the same."""
    return "url-" + hashlib.sha256(url.encode()).hexdigest()[:16]


def valid_domain(d) -> bool:
    """Accepts a normalized domain (`example.com`) or `host/path` prefix
    (up to 4 lowercase segments, no wildcards/queries/quotes/backslashes)."""
    if not isinstance(d, str) or len(d) > MAX_KEY_LEN:
        return False
    host, sep, path = d.partition("/")
    if not DOMAIN.match(host):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    if not sep:
        return True
    if not path or path.endswith("/") or "//" in path:
        return False
    segs = path.split("/")
    if len(segs) > MAX_PATH_SEGMENTS:
        return False
    return all(s not in (".", "..") and bool(PATH_SEG.match(s)) for s in segs)


def looks_private(key) -> bool:
    """A name on a private network, or a path with an email address or what
    looks like a secret or an account's id (a UUID, or 20 letters and digits
    in a row with at least 4 of each)."""
    host, _, path = key.partition("/")
    if host.endswith(PRIVATE_SUFFIXES):
        return True
    if EMAIL.search(path) or UUID.search(path):
        return True
    return any(min(sum(c.isdigit() for c in run), sum(c.isalpha() for c in run)) >= 4 for run in ALNUM_RUN.findall(path))


def valid_url(u) -> bool:
    if not isinstance(u, str) or len(u) > 2000 or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in u):
        return False
    try:
        p = urllib.parse.urlsplit(u)
        port = p.port
    except ValueError:
        return False
    return p.scheme == "https" and bool(p.hostname) and not p.username and not p.password and port in (None, 443)


def write_atomic(path, data, fsync=False):
    # Unique per thread and process, so no two writers share a temp file.
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            if fsync:
                f.flush()
                os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise


def load(path):
    try:
        with open(path) as f:
            store = json.load(f)
    except FileNotFoundError:
        store = {}
    except (ValueError, RecursionError):
        print(f"{path}: not valid JSON, starting with an empty store", file=sys.stderr)
        store = {}
    if not isinstance(store, dict):
        print(f"{path}: expected JSON object, starting with an empty store", file=sys.stderr)
        store = {}
    return {
        "domains": store["domains"] if isinstance(store.get("domains"), dict) else {},
        "lists": store["lists"] if isinstance(store.get("lists"), dict) else {},
    }


def save(path, store):
    write_atomic(path, json.dumps(store, sort_keys=True).encode(), fsync=True)


@contextlib.contextmanager
def locked_store(path):
    """Yields the store, saved on a clean exit. The load-mutate-save runs
    under a thread lock and a flock, so other threads and other processes
    (serve and collect) can't interleave and drop each other's entries."""
    with _thread_lock, open(path + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        store = load(path)
        yield store
        save(path, store)


def add(store, body, now):
    """Records a request's entries. Returns (accepted, refused)."""
    domains = body.get("domains", []) if isinstance(body, dict) else []
    lists = body.get("lists", []) if isinstance(body, dict) else []
    if not isinstance(domains, list) or not isinstance(lists, list) or len(domains) > MAX_PER_REQUEST or len(lists) > MAX_LISTS_PER_REQUEST:
        return 0, 1
    accepted = refused = 0
    for kind, items, valid, cap in (("domains", domains, valid_domain, MAX_DOMAINS), ("lists", lists, valid_url, MAX_LISTS)):
        table = store[kind]
        for item in items:
            if valid(item) and (item in table or len(table) < cap):
                table[item] = now
                accepted += 1
            else:
                refused += 1
    return accepted, refused


def expire(store, now):
    cutoff = now - EXPIRE_DAYS * 86400
    for kind in ("domains", "lists"):
        store[kind] = {k: t for k, t in store[kind].items() if t >= cutoff}


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def server_bind(self):  # the default also looks up this host's name, which can take seconds
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address):  # the default prints the address
        print(f"request failed: {failure(sys.exc_info()[1])}", file=sys.stderr)


class RateLimit:
    """At most `limit` requests per key in each window, in memory only."""

    def __init__(self, limit, window):
        self.limit, self.window = limit, window
        self.lock = threading.Lock()
        self.counts = {}  # key: (window start, requests)
        self.swept = 0.0

    def wait(self, key, now):
        """Counts a request. Returns 0 to allow it, or the seconds to wait."""
        with self.lock:
            if now - self.swept >= self.window:
                self.counts = {k: v for k, v in self.counts.items() if now - v[0] < self.window}
                self.swept = now
            start, count = self.counts.get(key, (now, 0))
            if now - start >= self.window:
                start, count = now, 0
            if count >= self.limit:
                return max(1, math.ceil(start + self.window - now))
            self.counts[key] = (start, count + 1)
            return 0


def env_flag(name, default):
    """0 or 1. Anything else stops the server, so a typo can't open it up."""
    value = os.environ.get(name) or default
    if value not in ("0", "1"):
        raise ValueError(f"{name} must be 0 or 1")
    return value == "1"


def load_storekit():
    """storekit_jws.py, by path: `python3 -I` leaves this directory out of
    the import path. Only serve needs it, and the cryptography package."""
    spec = importlib.util.spec_from_file_location("storekit_jws", os.path.join(HERE, "storekit_jws.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def serve(store_path, token_file, port):
    with open(token_file) as f:
        token = f.read().strip()
    if not token:
        raise ValueError(f"{token_file}: empty token")
    expected_auth = f"Bearer {token}".encode()
    in_flight = threading.BoundedSemaphore(MAX_CONCURRENT_SUBMITS)
    require_jws = env_flag("WDNS_SUBMIT_REQUIRE_JWS", "0")
    allow_sandbox = env_flag("WDNS_SUBMIT_ALLOW_SANDBOX", "1")
    bundle_id = os.environ.get("WDNS_SUBMIT_BUNDLE_ID") or "skula.wDNS"
    subscribers = RateLimit(SUBSCRIBER_REQUESTS, SUBSCRIBER_WINDOW_SECONDS)
    try:
        storekit = load_storekit()
        with open(APPLE_ROOT, "rb") as f:
            root_pem = f.read()
    except (ImportError, OSError) as e:
        if require_jws:
            raise
        # An image or bin directory from before this check: keep serving the
        # apps that send only the access token.
        print(f"can't check App Store transactions: {type(e).__name__}", file=sys.stderr)
        storekit = root_pem = None

    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = 15  # set on the connection in setup(): a stalled client can't hold its thread

        def log_message(self, *args):  # no request logs
            pass

        def reply(self, status, body, extra_headers=()):
            data = json.dumps(body).encode()
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                for key, value in extra_headers:
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(data)
            except OSError:
                pass

        def do_GET(self):
            if self.path == "/health":
                return self.reply(200, {"ok": True})
            self.reply(404, {"error": "not found"})

        def refuse_unauthorized(self):
            """Replies and returns True unless the request may submit. A
            transaction that's there has to be good: a bad one is never
            excused by the access token."""
            jws = self.headers.get("X-App-Store-JWS")
            if jws is None:
                auth = (self.headers.get("Authorization") or "").encode("utf-8", errors="surrogateescape")
                if not require_jws and hmac.compare_digest(auth, expected_auth):
                    return False
                self.reply(401, {"error": "unauthorized"})
                return True
            if storekit is None:
                self.reply(503, {"error": "unavailable"})
                return True
            try:
                plan = storekit.verify_storekit_transaction_jws(
                    jws, root_pem=root_pem, bundle_id=bundle_id, product_ids=PLAN_IDS, allow_sandbox=allow_sandbox)
            except storekit.JWSError:  # not logged: a refusal is about someone's purchase
                self.reply(401, {"error": "unauthorized"})
                return True
            wait = subscribers.wait(plan["subscriber"], time.monotonic())
            if wait:
                self.reply(429, {"error": "too many requests"}, (("Retry-After", str(wait)),))
                return True
            return False

        def do_POST(self):
            if self.path != "/submit":
                return self.reply(404, {"error": "not found"})
            if self.refuse_unauthorized():
                return
            cl = self.headers.get("Content-Length")
            if cl is None or not cl.isascii() or not cl.isdigit():
                return self.reply(400, {"error": "bad content-length"})
            length = int(cl)
            if length == 0:
                return self.reply(400, {"error": "bad content-length"})
            if length > MAX_BODY_BYTES:
                return self.reply(413, {"error": "too large"})
            if not in_flight.acquire(blocking=False):
                return self.reply(429, {"error": "too many requests"}, (("Retry-After", "5"),))
            try:
                try:
                    raw = self.rfile.read(length)
                except TimeoutError:
                    return self.reply(408, {"error": "timeout"})
                except OSError:  # the client went away
                    return
                if len(raw) != length:
                    return self.reply(400, {"error": "truncated body"})
                try:
                    body = json.loads(raw)
                except (ValueError, RecursionError):
                    return self.reply(400, {"error": "not JSON"})
                if not isinstance(body, dict):
                    return self.reply(400, {"error": "expected JSON object"})
                with locked_store(store_path) as store:
                    accepted, refused = add(store, body, int(time.time()))
            finally:
                in_flight.release()
            self.reply(200, {"accepted": accepted, "refused": refused})

    Server(("0.0.0.0", port), Handler).serve_forever()


class PinnedHTTPS(http.client.HTTPSConnection):
    """Connects to addresses checked beforehand, so the name can't
    resolve to a private one between the check and the connection."""

    def __init__(self, host, addresses):
        super().__init__(host, 443, timeout=20, context=ssl.create_default_context())
        self.addresses = [addresses] if isinstance(addresses, str) else list(addresses)

    def connect(self):
        error = OSError(f"no address for {self.host}")
        for address in self.addresses:
            try:
                sock = socket.create_connection((address, 443), self.timeout)
            except OSError as e:
                error = e
                continue
            try:
                self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
            except BaseException:
                sock.close()
                raise
            return
        raise error


def public_addresses(host):
    """Every global address for host, IPv4 first: an IPv4-only container
    can't reach the IPv6 ones of a dual-stack host."""
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    found = []
    for family in (socket.AF_INET, socket.AF_INET6):
        for info in infos:
            address = info[4][0]
            if info[0] == family and address not in found and ipaddress.ip_address(address).is_global:
                found.append(address)
    if not found:
        raise FetchError("no public address")
    return found


def public_address(host):
    return public_addresses(host)[0]


def fetch(url, redirects=3, deadline=None, validators=None):
    if deadline is None:
        deadline = time.monotonic() + FETCH_DEADLINE_SECONDS
    def remaining():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("download deadline exceeded")
        return left

    p = urllib.parse.urlsplit(url)
    if not valid_url(url):
        raise FetchError("not an https URL")
    conn = PinnedHTTPS(p.hostname, public_addresses(p.hostname))
    conn.timeout = min(20, remaining())
    try:
        path = (p.path or "/") + (f"?{p.query}" if p.query else "")
        headers = {"User-Agent": "wDNS-build", "Accept-Encoding": "identity"}
        if validators:
            if validators.get("etag"):
                headers["If-None-Match"] = validators["etag"]
            if validators.get("last_modified"):
                headers["If-Modified-Since"] = validators["last_modified"]
        conn.request("GET", path, headers=headers)
        if conn.sock is not None:
            conn.sock.settimeout(remaining())
        r = conn.getresponse()
        if r.status == 304:
            return None, validators or {}
        if r.status in (301, 302, 303, 307, 308) and redirects > 0:
            location = r.getheader("Location")
            if not location:
                raise FetchError(f"HTTP {r.status} without Location")
            return fetch(urllib.parse.urljoin(url, location), redirects - 1, deadline=deadline, validators=validators)
        if r.status != 200:
            raise FetchError(f"HTTP {r.status}")
        next_meta = {
            "url": url,
            "etag": r.getheader("ETag"),
            "last_modified": r.getheader("Last-Modified"),
        }
        chunks = []
        total = 0
        try:
            while True:
                if conn.sock is not None:
                    conn.sock.settimeout(remaining())
                else:
                    remaining()
                chunk = r.read(min(65536, MAX_LIST_BYTES + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_LIST_BYTES:
                    raise FetchError("larger than 20 MB")
                chunks.append(chunk)
        except Exception as e:
            partial = getattr(e, "partial", b"")
            e.bytes_read = total + (len(partial) if isinstance(partial, (bytes, bytearray)) else 0)
            raise
        return b"".join(chunks), next_meta
    finally:
        conn.close()


def collect(store_path, lists_dir, cache_dir):
    with locked_store(store_path) as store:
        expire(store, int(time.time()))
    os.makedirs(cache_dir, exist_ok=True)
    write_atomic(os.path.join(lists_dir, "submitted.txt"), "".join(d + "\n" for d in sorted(store["domains"])).encode())
    ordered = sorted(store["lists"], key=lambda u: -store["lists"][u])

    bytes_lock = threading.Lock()
    downloaded_bytes = [0]

    def download_one(url):
        name = list_id(url) + ".txt"
        cached = os.path.join(cache_dir, name)
        meta_path = os.path.join(cache_dir, list_id(url) + ".meta.json")
        have_cache = os.path.isfile(cached) and os.path.getsize(cached) > 0
        meta = None
        if have_cache and os.path.isfile(meta_path):
            try:
                with open(meta_path, "r") as f:
                    loaded = json.load(f)
                if loaded.get("url") == url:
                    meta = loaded
            except Exception:
                meta = None
        bytes_read = 0
        try:
            res = fetch(url, validators=meta) if meta else fetch(url)
            body, next_meta = res if isinstance(res, tuple) else (res, None)
            if body is None and have_cache:
                os.utime(cached, None)
            else:
                if body is None:
                    res = fetch(url)
                    body, next_meta = res if isinstance(res, tuple) else (res, None)
                bytes_read = len(body)
                write_atomic(cached, body)
                if next_meta is not None:
                    write_atomic(meta_path, json.dumps(next_meta).encode())
        except Exception as e:  # keep the last good copy
            bytes_read = getattr(e, "bytes_read", 0)
            print(f"{list_id(url)}: {failure(e)}", file=sys.stderr)
            with bytes_lock:
                downloaded_bytes[0] += bytes_read
            if not have_cache:
                return name, None, 0
            return name, cached, os.path.getsize(cached)
        with bytes_lock:
            downloaded_bytes[0] += bytes_read
        return name, cached, os.path.getsize(cached)

    # Fetch in bounded waves in recency order, enforcing both the included size cap
    # and a cumulative actual-bytes-downloaded budget (including skipped/failed reads,
    # excluding 304 cache hits) so excess URLs cannot waste gigabytes of bandwidth.
    total = 0
    download_budget = MAX_TOTAL_LIST_BYTES * 2
    idx = 0
    wave_size = 8
    with concurrent.futures.ThreadPoolExecutor(max_workers=wave_size) as pool:
        while idx < len(ordered) and total < MAX_TOTAL_LIST_BYTES and downloaded_bytes[0] < download_budget:
            wave = ordered[idx:idx + wave_size]
            idx += len(wave)
            results = list(pool.map(download_one, wave))
            for url, (name, cached, size) in zip(wave, results):
                if cached is None:
                    continue
                if total + size > MAX_TOTAL_LIST_BYTES:
                    print(f"{list_id(url)}: over the total size cap, left out", file=sys.stderr)
                    continue
                total += size
                dest = os.path.join(lists_dir, name)
                tmp = f"{dest}.{os.getpid()}.tmp"
                try:
                    with contextlib.suppress(OSError):
                        os.remove(tmp)
                    try:
                        os.link(cached, tmp)
                    except OSError:
                        shutil.copyfile(cached, tmp)
                    os.replace(tmp, dest)
                except BaseException:
                    with contextlib.suppress(OSError):
                        os.remove(tmp)
                    raise
    # Cached copies of lists no one sends anymore (keep validator sidecars too).
    keep = {list_id(u) + ext for u in store["lists"] for ext in (".txt", ".meta.json")}
    for name in os.listdir(cache_dir):
        if name not in keep:
            with contextlib.suppress(FileNotFoundError):
                os.remove(os.path.join(cache_dir, name))
    print(f"submitted: {len(store['domains'])} domains, {len(store['lists'])} lists")


def publish(build_dir, version, additions=True):
    """Writes the public superset and manifest; returns the ids of the lists to publish."""
    with open(os.path.join(build_dir, "manifest.json")) as f:
        manifest = json.load(f)
    lists = [l for l in manifest["lists"] if l["id"] != "submitted" and (additions or not CUSTOM_LIST_ID.match(l["id"]))]

    def keys(id):  # sorted by `wdns pir`; an empty list is one blank line
        with open(os.path.join(build_dir, "lists", f"{id}.txt"), "rb") as f:
            yield from (line for line in f if line != b"\n")

    # An allowlist's file holds what it allows, which the database doesn't have.
    sources = [keys(l["id"]) for l in lists if not l.get("allowlist")]
    if additions and any(l["id"] == "submitted" for l in manifest["lists"]):
        sources.append(k for k in keys("submitted") if not looks_private(k.decode().rstrip("\n")))
    count, last = 0, None
    target = os.path.join(build_dir, "public-superset.txt")
    with open(target + ".tmp", "wb") as f:
        for key in heapq.merge(*sources):
            if key != last:
                f.write(key)
                count, last = count + 1, key
    os.replace(target + ".tmp", target)
    manifest.update(version=version, superset=count, lists=lists)
    os.makedirs(os.path.join(build_dir, "public"), exist_ok=True)
    write_atomic(os.path.join(build_dir, "public", "manifest.json"), json.dumps(manifest, indent=1).encode())
    return [l["id"] for l in lists]


if __name__ == "__main__":
    cmd, args = (sys.argv[1], sys.argv[2:]) if len(sys.argv) > 1 else ("", [])
    if cmd == "serve" and len(args) == 3:
        serve(args[0], args[1], int(args[2]))
    elif cmd == "collect" and len(args) == 3:
        collect(*args)
    elif cmd == "publish" and len(args) == 2:
        print("\n".join(publish(*args, additions=os.environ.get("WDNS_PUBLISH_SUBMISSIONS", "1") != "0")))
    else:
        sys.exit(__doc__)
