#!/usr/bin/env python3
"""Stage 1 + Stage 2 offline URL-path compiler for wDNS iOS (NEURLFilter).

Usage:
  compile-urls.py stage1 <out.txt> --url-catalog <url-lists.json>
      --curated <url-paths-curated.txt> --exceptions <path-exceptions.txt>
      --cache <cache-dir> [--crawl-tsv <crawl-observations.tsv>] [--wdns <bin>]
      Fetches GPL-3.0 filter sources in parallel (falling back to cached copies),
      runs `wdns url-compile` (Stage 1 static + optional Stage 2 crawl TSV), and
      enforces the automated breakage-canary gate before writing <out.txt>.

  compile-urls.py bigquery-sql [--rank 1000000] [--date YYYY-MM-01]
      Prints the slim BigQuery SQL query against `httparchive.crawl.requests`
      (mobile CrUX sites, ~1 GB for top 100k, ~10 GB for top 1M: $0 within the
      1 TiB/month BigQuery free tier).

  compile-urls.py label-crawl <httparchive.csv> <out-observations.tsv>
      --sources <dir-of-filter-lists>
      Streams a BigQuery CSV export (`url,page,type,is_main_document`) and labels
      every observed mobile request against EasyList/EasyPrivacy/AdGuard/uBO
      (using `adblock` / adblock-rust when installed, or a fast built-in matcher
      for generic paths, wildcards, `$third-party`, `$script`/`$image`/`$xhr`,
      and `@@` exceptions), emitting the exact TSV format `wdns url-compile --crawl`
      consumes for tainted-trie prefix collapsing.

  compile-urls.py check-canary <url-paths.txt>
      Verifies that zero high-value benign URLs (Apple/iCloud, OAuth, shipping
      tracking, music tracks, video playback, checkout, messaging) match any
      compiled host/path prefix. Exits 1 if any breakage is detected.
"""
from __future__ import annotations

import argparse, concurrent.futures, csv, gzip, json, os, re, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

# Benign URLs that must NEVER be blocked by any compiled host/path prefix.
BREAKAGE_CANARIES = [
    "https://www.apple.com/",
    "https://www.icloud.com/",
    "https://idmsa.apple.com/appleauth/auth/signin",
    "https://accounts.google.com/v3/signin",
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    "https://www.ups.com/track?tracknum=1Z999AA10123456784",
    "https://www.fedex.com/fedextrack/?trknbr=123456789012",
    "https://tools.usps.com/go/TrackConfirmAction",
    "https://www.dhl.com/us-en/home/tracking.html",
    "https://soundcloud.com/tracks/12345",
    "https://open.spotify.com/track/4cOdK2wGLETKBW3PvgPWqT",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.youtube.com/embed/dQw4w9WgXcQ",
    "https://www.facebook.com/messages/t/12345",
    "https://www.facebook.com/login/",
    "https://www.instagram.com/accounts/login/",
    "https://www.reddit.com/login/",
    "https://www.reddit.com/svc/shreddit/events",
    "https://www.reddit.com/timings",
    "https://www.amazon.com/gp/cart/view.html",
    "https://www.amazon.com/gp/buy/spc/handlers/display.html",
    "https://newyork.craigslist.org/ads/",
    "https://github.com/0xCUB3/wDNS",
]


def write_atomic(path, data: bytes):
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def read_meta(path: str) -> dict:
    try:
        with open(path, "r") as f:
            return json.load(f)
    except Exception:
        return {}


def download_with_retries(url: str, meta: dict | None = None) -> tuple[bytes | None, dict]:
    headers = {"User-Agent": "wDNS-build", "Accept-Encoding": "gzip"}
    if meta:
        if meta.get("etag"):
            headers["If-None-Match"] = meta["etag"]
        if meta.get("last_modified"):
            headers["If-Modified-Since"] = meta["last_modified"]
    for attempt in range(3):
        try:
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
    raise RuntimeError("unreachable")


def fetch_sources(catalog_path: str, cache_dir: str) -> list[str]:
    os.makedirs(cache_dir, exist_ok=True)
    with open(catalog_path) as f:
        sources = json.load(f).get("sources", [])

    def fetch_one(src):
        path = os.path.join(cache_dir, f"{src['id']}.txt")
        meta_path = os.path.join(cache_dir, f"{src['id']}.meta.json")
        have_cache = os.path.isfile(path) and os.path.getsize(path) > 0
        meta = read_meta(meta_path) if have_cache else None
        if meta and meta.get("url") != src["url"]:
            meta = None
        try:
            body, next_meta = download_with_retries(src["url"], meta)
        except Exception as e:
            if not have_cache:
                raise RuntimeError(f"{src['id']}: {e}, and no cached copy") from e
            print(f"warning: {src['id']}: {e}; using cached copy", file=sys.stderr)
        else:
            if body is None and have_cache:
                os.utime(path, None)
            else:
                if body is None:
                    body, next_meta = download_with_retries(src["url"], None)
                write_atomic(path, body)
                write_atomic(meta_path, json.dumps(next_meta).encode())
        return path

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        return list(pool.map(fetch_one, sources))


def url_keys_for_canary(url: str, max_segments: int = 4) -> list[str]:
    """Emulates iOS 27 NERegexURLParser host-suffix x path-prefix enumeration."""
    p = urllib.parse.urlsplit(url)
    host = (p.hostname or "").lower()
    if host.startswith("www.") and "." in host[4:]:
        host = host[4:]
    segs = [s.lower() for s in p.path.split("/") if s][:max_segments]
    labels = host.split(".")
    host_suffixes = [".".join(labels[i:]) for i in range(max(0, len(labels) - 1)) if len(labels) - i >= 2]
    keys = list(host_suffixes)
    for depth in range(1, len(segs) + 1):
        prefix = "/".join(segs[:depth])
        for h in host_suffixes:
            keys.append(f"{h}/{prefix}")
    return keys


def check_canary(keys_file: str) -> list[tuple[str, str]]:
    with open(keys_file, encoding="utf-8") as f:
        blocked = {line.strip() for line in f if line.strip()}
    hits = []
    for url in BREAKAGE_CANARIES:
        for k in url_keys_for_canary(url):
            if k in blocked:
                hits.append((url, k))
                break
    return hits


def bigquery_sql(rank: int, date: str | None) -> str:
    date_clause = f"DATE('{date}')" if date else "(SELECT MAX(date) FROM `httparchive.crawl.requests`)"
    return f"""-- Slim HTTP Archive mobile subresource export for wDNS Stage 2 URL compilation.
-- Columnar projection of only 4 fields keeps scan size to ~1 GB (top 100k) or ~10 GB (top 1M),
-- well inside BigQuery's 1 TiB/month free tier ($0). Never select `payload` or `summary`.
SELECT
  url,
  NET.HOST(page) AS page_host,
  type,
  is_main_document
FROM `httparchive.crawl.requests`
WHERE date = {date_clause}
  AND client = 'mobile'
  AND is_root_page = TRUE
  AND rank <= {rank}
  AND url IS NOT NULL
  AND STARTS_WITH(url, 'http')
"""


# Resource types mapped to adblock filter modifier names.
TYPE_MAP = {
    "script": "script",
    "image": "image",
    "xmlhttprequest": "xmlhttprequest",
    "fetch": "xmlhttprequest",
    "subdocument": "subdocument",
    "iframe": "subdocument",
    "stylesheet": "stylesheet",
    "css": "stylesheet",
    "media": "media",
    "font": "font",
    "ping": "ping",
    "other": "other",
    "html": "document",
    "document": "document",
}


class BuiltinMatcher:
    """Zero-dependency fallback adblock matcher for Stage 2 crawl labeling when
    `adblock` (adblock-rust Python bindings) is not installed. Handles generic
    path substrings, `||host/path` prefixes, wildcards, `$third-party`, resource
    types and `@@` exceptions cleanly."""

    def __init__(self, list_paths: list[str]):
        self.block_host: dict[str, list] = {}
        self.allow_host: dict[str, list] = {}
        self.allow_gen = []
        self.block_gen_complex = []
        self._block_gen_literals: list[str] = []
        self._block_gen_re = None
        for p in list_paths:
            with open(p, encoding="utf-8", errors="ignore") as f:
                for raw in f:
                    self._add(raw.strip())
        if self._block_gen_literals:
            # One compiled alternation regex beats scanning thousands of substrings per row.
            unique = sorted(set(self._block_gen_literals))
            self._block_gen_re = re.compile("|".join(re.escape(s) for s in unique))

    def _add(self, line: str):
        if not line or line.startswith(("!", "[")) or "##" in line or "#@#" in line or "#?#" in line:
            return
        is_allow = line.startswith("@@")
        body = line[2:] if is_allow else line
        third_party = None
        req_types = set()
        if "$" in body:
            body, opt_str = body.rsplit("$", 1)
            for opt in opt_str.split(","):
                o = opt.strip().lower()
                if not o:
                    continue
                if o in ("third-party", "3p"):
                    third_party = True
                elif o in ("~third-party", "~3p", "first-party", "1p"):
                    third_party = False
                elif o in ("redirect", "redirect-rule", "badfilter", "removeparam", "csp", "generichide", "elemhide", "popup") or o.startswith(("redirect=", "domain=", "from=", "csp=", "removeparam=")):
                    return  # skip action/domain-scoped rules in fallback matcher
                elif o in ("script", "image", "xmlhttprequest", "xhr", "subdocument", "stylesheet", "media", "ping"):
                    req_types.add("xmlhttprequest" if o == "xhr" else o)
        # Distinguish real /regex/ rules from literal generic path rules like /ads/ or /pagead/.
        if not body:
            return
        if body.startswith("/") and body.endswith("/") and len(body) > 2:
            if not re.fullmatch(r"/[a-zA-Z0-9._~/-]+/", body):
                return
        if body.startswith("||"):
            rest = body[2:].rstrip("^|").lower()
            if not rest or "*" in rest.split("/", 1)[0]:
                return
            if "/" not in rest:
                host, sub, rx, anchored = rest, "", None, True
            else:
                host, path = rest.split("/", 1)
                if not path:
                    sub, rx, anchored = "", None, True
                else:
                    sub = "/" + path
                    rx = re.compile("^" + re.escape(sub).replace(r"\*", ".*").replace(r"\^", r"(?:[^a-z0-9_.%-]|$)")) if ("*" in path or "^" in path) else None
                    anchored = True
            target = self.allow_host if is_allow else self.block_host
            target.setdefault(host, []).append((sub, rx, anchored, third_party, req_types))
        elif body.startswith("/") and len(body) >= 4:
            sub = body.rstrip("^|").lower()
            rx = re.compile(re.escape(sub).replace(r"\*", ".*").replace(r"\^", r"(?:[^a-z0-9_.%-]|$)")) if ("*" in sub or "^" in sub) else None
            if is_allow:
                self.allow_gen.append((sub, rx, False, third_party, req_types))
            elif rx is None and third_party is None and not req_types:
                self._block_gen_literals.append(sub)
            else:
                self.block_gen_complex.append((sub, rx, False, third_party, req_types))

    @staticmethod
    def _matches(entry, path: str, is_3p: bool, rtype: str) -> bool:
        sub, rx, anchored, tp, types = entry
        if tp is not None and tp != is_3p:
            return False
        if types and rtype not in types:
            return False
        if not sub:
            return True
        if rx is not None:
            return bool(rx.search(path))
        return path.startswith(sub) if anchored else (sub in path)

    @staticmethod
    def _host_suffixes(host: str):
        cur = host
        while cur:
            yield cur
            dot = cur.find(".")
            if dot < 0:
                break
            cur = cur[dot + 1:]

    def check(self, url: str, page_host: str, rtype: str) -> tuple[bool, bool]:
        p = urllib.parse.urlsplit(url)
        host = (p.hostname or "").lower()
        path = ((p.path or "/") + (f"?{p.query}" if p.query else "")).lower()
        ph = (page_host or "").lower()
        h2 = ".".join(host.split(".")[-2:])
        p2 = ".".join(ph.split(".")[-2:])
        is_3p = bool(ph) and h2 != p2
        suffixes = list(self._host_suffixes(host))
        for s in suffixes:
            for e in self.allow_host.get(s, ()):
                if self._matches(e, path, is_3p, rtype):
                    return False, True
        for e in self.allow_gen:
            if self._matches(e, path, is_3p, rtype):
                return False, True
        for s in suffixes:
            for e in self.block_host.get(s, ()):
                if self._matches(e, path, is_3p, rtype):
                    return True, False
        if self._block_gen_re is not None and self._block_gen_re.search(path):
            return True, False
        for e in self.block_gen_complex:
            if self._matches(e, path, is_3p, rtype):
                return True, False
        return False, False


def label_crawl(csv_path: str, out_tsv: str, sources_dir: str):
    list_paths = sorted(
        os.path.join(sources_dir, n)
        for n in os.listdir(sources_dir)
        if n.endswith(".txt")
    )
    engine = None
    try:
        import adblock  # optional fast adblock-rust binding

        fset = adblock.FilterSet()
        for lp in list_paths:
            with open(lp, encoding="utf-8", errors="ignore") as f:
                fset.add_filters(f.read().splitlines())
        engine = adblock.Engine(fset)
        print("label-crawl: using adblock-rust engine", file=sys.stderr)
    except ImportError:
        matcher = BuiltinMatcher(list_paths)
        print("label-crawl: using built-in matcher (install `adblock` for full adblock-rust regex parity)", file=sys.stderr)

    rows = blocked_n = excepted_n = 0
    with open(csv_path, encoding="utf-8", errors="ignore", newline="") as fin, open(out_tsv, "w", encoding="utf-8") as fout:
        reader = csv.DictReader(fin)
        for row in reader:
            url = (row.get("url") or "").strip()
            page = (row.get("page_host") or row.get("page") or "").strip()
            rtype = TYPE_MAP.get((row.get("type") or "other").strip().lower(), "other")
            is_main = str(row.get("is_main_document") or "").strip().lower() in ("true", "1", "t")
            is_html = rtype == "document" or is_main
            if not url.startswith("http"):
                continue
            page_url = page if page.startswith("http") else (f"https://{page}/" if page else url)
            if engine is not None:
                res = engine.check_network_urls(url=url, source_url=page_url, request_type=rtype)
                is_excepted = bool(res.exception)
                is_blocked = bool(res.matched) and not is_excepted
            else:
                is_blocked, is_excepted = matcher.check(url, urllib.parse.urlsplit(page_url).hostname or "", rtype)
            page_host = (urllib.parse.urlsplit(page_url).hostname or "").lower()
            fout.write(f"{url}\t{page_host}\t{int(is_main)}\t{int(is_html)}\t{int(is_blocked)}\t{int(is_excepted)}\n")
            rows += 1
            blocked_n += int(is_blocked)
            excepted_n += int(is_excepted)
    print(f"label-crawl: {rows} rows, {blocked_n} blocked, {excepted_n} excepted -> {out_tsv}", file=sys.stderr)


def run_stage1(args):
    sources = fetch_sources(args.url_catalog, args.cache)
    if args.curated and os.path.exists(args.curated):
        sources.append(args.curated)
    tmp_out = f"{args.out}.{os.getpid()}.tmp"
    cmd = args.wdns.split() + ["url-compile", tmp_out]
    if args.exceptions and os.path.exists(args.exceptions):
        cmd += ["--exceptions", args.exceptions]
    if args.crawl_tsv and os.path.exists(args.crawl_tsv):
        cmd += ["--crawl", args.crawl_tsv]
    if args.report:
        cmd += ["--report", args.report]
    cmd += sources
    subprocess.run(cmd, check=True)
    hits = check_canary(tmp_out)
    if hits:
        os.remove(tmp_out)
        detail = ", ".join(f"{u} (matched {k})" for u, k in hits)
        raise SystemExit(f"breakage canary failed: {detail}")
    os.replace(tmp_out, args.out)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s1 = sub.add_parser("stage1")
    s1.add_argument("out")
    s1.add_argument("--url-catalog", required=True)
    s1.add_argument("--curated", default="")
    s1.add_argument("--exceptions", default="")
    s1.add_argument("--cache", required=True)
    s1.add_argument("--crawl-tsv", default="")
    s1.add_argument("--report", default="")
    s1.add_argument("--wdns", default="wdns")

    bq = sub.add_parser("bigquery-sql")
    bq.add_argument("--rank", type=int, default=1_000_000)
    bq.add_argument("--date", default=None)

    lc = sub.add_parser("label-crawl")
    lc.add_argument("csv_path")
    lc.add_argument("out_tsv")
    lc.add_argument("--sources", required=True)

    cc = sub.add_parser("check-canary")
    cc.add_argument("keys_file")

    args = p.parse_args()
    if args.cmd == "stage1":
        run_stage1(args)
    elif args.cmd == "bigquery-sql":
        print(bigquery_sql(args.rank, args.date))
    elif args.cmd == "label-crawl":
        label_crawl(args.csv_path, args.out_tsv, args.sources)
    elif args.cmd == "check-canary":
        hits = check_canary(args.keys_file)
        if hits:
            for u, k in hits:
                print(f"FAIL {u} matched {k}", file=sys.stderr)
            sys.exit(1)
        print(f"ok: {len(BREAKAGE_CANARIES)} breakage canaries passed")


if __name__ == "__main__":
    main()
