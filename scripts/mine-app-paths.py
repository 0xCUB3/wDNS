#!/usr/bin/env python3
"""Static APK/IPA/bundle scanner for first-party ad & tracker URL paths.

Scans DEX/binary strings and bundled JSON configs inside one or more .apk/.ipa
files, extracts candidate first-party `host/path` ad endpoints, and filters out
anything already covered by live wDNS lists (`hagezi-pro`, `hagezi-tif`,
`url-paths`) or `catalog/path-exceptions.txt`.

Usage:
    python3 scripts/mine-app-paths.py path/to/app.apk [...]
"""

import gzip
import json
import pathlib
import re
import sys
import urllib.request
import zipfile

AD_KEYWORDS = (
    "ad-search", "ad_search", "ads/", "/ads", "/ad/", "pagead", "prebid",
    "kevel", "adzerk", "liberty", "fp-pla", "pla-", "sponsored", "promo",
    "branding/public", "bidrequest", "impression", "telemetry", "metrics",
    "log_event", "firelog", "analytics", "adserver", "nativead", "unified_auction",
)

SKIP_HOSTS = (
    "github.com", "developer.android.com", "developers.google.com",
    "developers.facebook.com", "chromium.googlesource.com", "w3.org",
    "schema.org", "apache.org", "schemas.android.com", "play.google.com",
    "apps.apple.com", "support.apple.com", "apple.com", "googleapis.com",
)

URL_RE = re.compile(rb"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(/[A-Za-z0-9._/%-]+)")


def ancestors(key: str) -> set[str]:
    out = {key}
    parts = key.split("/", 1)
    host = parts[0]
    if len(parts) == 2:
        out.add(host)
        p = host
        for seg in parts[1].split("/"):
            p += "/" + seg
            out.add(p)
    labels = host.split(".")
    for i in range(1, len(labels) - 1):
        out.add(".".join(labels[i:]))
    return out


def fetch_wdns_sets() -> dict[str, set[str]]:
    def get(url: str) -> bytes:
        req = urllib.request.Request(url, headers={"User-Agent": "wDNS-miner/0.1"})
        return urllib.request.urlopen(req, timeout=20).read()

    manifest = json.loads(get("https://dl.wdns.app/manifest.json"))
    base = "https://dl.wdns.app/" + manifest["base"]
    out = {}
    for lid in ("hagezi-pro", "hagezi-tif", "url-paths"):
        raw = get(f"{base}lists/{lid}.txt.gz")
        out[lid] = set(gzip.decompress(raw).decode("utf-8", "ignore").splitlines())
    return out


def load_exceptions(repo_root: pathlib.Path) -> set[str]:
    p = repo_root / "catalog" / "path-exceptions.txt"
    if not p.exists():
        return set()
    return {
        line.strip().lower()
        for line in p.read_text().splitlines()
        if line.strip() and not line.strip().startswith(("#", "!"))
    }


def scan_archive(path: pathlib.Path) -> set[str]:
    candidates: set[str] = set()
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if not name.endswith((".dex", ".json", ".xml", ".plist", ".js")):
                continue
            data = z.read(name)
            for host_b, path_b in URL_RE.findall(data):
                host = host_b.decode("ascii", "ignore").lower()
                if host.startswith("www."):
                    host = host[4:]
                if any(host == s or host.endswith("." + s) for s in SKIP_HOSTS):
                    continue
                if any(l.startswith("-") or l.endswith("-") for l in host.split(".")):
                    continue
                segs = [s for s in path_b.decode("ascii", "ignore").strip("/").split("/") if s][:4]
                if not segs:
                    continue
                key = f"{host}/{'/'.join(segs)}".lower()
                if any(k in key for k in AD_KEYWORDS):
                    candidates.add(key)
    return candidates


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip())
        return 2
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    exceptions = load_exceptions(repo_root)
    print("Fetching live wDNS lists from dl.wdns.app...", file=sys.stderr)
    live = fetch_wdns_sets()

    for arg in sys.argv[1:]:
        p = pathlib.Path(arg)
        found = scan_archive(p)
        unblocked = []
        for key in sorted(found):
            anc = ancestors(key)
            if anc & exceptions:
                continue
            if any(anc & s for s in live.values()):
                continue
            unblocked.append(key)
        print(f"=== {p.name}: {len(unblocked)} unblocked candidates (of {len(found)} total) ===")
        for key in unblocked:
            print(f"  {key}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
