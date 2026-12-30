#!/usr/bin/env python3
"""Review user-submitted host/path rules from the server for promotion into
catalog/url-paths-curated.txt.

Usage:
    python3 scripts/review-submissions.py path/to/submissions.json
    python3 scripts/review-submissions.py host             # over ssh, as root unless user@host
    WDNS_HOST=host python3 scripts/review-submissions.py
"""

import gzip
import json
import os
import pathlib
import subprocess
import sys
import urllib.request


def load_lines(path: pathlib.Path) -> set[str]:
    if not path.exists():
        return set()
    return {
        l.strip().lower()
        for l in path.read_text().splitlines()
        if l.strip() and not l.strip().startswith(("#", "!"))
    }


def fetch_live_url_paths() -> set[str]:
    req = urllib.request.Request("https://dl.wdns.app/manifest.json", headers={"User-Agent": "wDNS-review/0.1"})
    manifest = json.loads(urllib.request.urlopen(req, timeout=20).read())
    url = "https://dl.wdns.app/" + manifest["base"] + "lists/url-paths.txt.gz"
    raw = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "wDNS-review/0.1"}), timeout=20).read()
    return set(gzip.decompress(raw).decode("utf-8", "ignore").splitlines())


def load_submissions(source: str) -> dict:
    path = pathlib.Path(source)
    if path.is_file():
        return json.loads(path.read_text())
    if source.endswith(".json") or "/" in source:
        sys.exit(f"{source}: no such file")
    host = source if "@" in source else f"root@{source}"
    out = subprocess.check_output(
        ["ssh", "--", host, "cat /srv/wdns/data/submissions.json 2>/dev/null || echo '{\"domains\":[],\"lists\":[]}'"]
    )
    return json.loads(out)


def main() -> int:
    source = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("WDNS_HOST")
    if not source:
        sys.exit(__doc__)
    repo = pathlib.Path(__file__).resolve().parent.parent
    curated = load_lines(repo / "catalog" / "url-paths-curated.txt")
    exceptions = load_lines(repo / "catalog" / "path-exceptions.txt")
    live = fetch_live_url_paths()
    subs = load_submissions(source)

    raw_domains = subs.get("domains", [])
    if isinstance(raw_domains, dict):
        items = sorted(raw_domains.items(), key=lambda kv: (-kv[1], kv[0]))
    else:
        items = [(d, 1) for d in sorted(set(raw_domains))]

    path_candidates = []
    for key, count in items:
        k = key.strip().lower()
        if "/" not in k:
            continue
        if k in curated or k in live or k in exceptions:
            continue
        path_candidates.append((k, count))

    print(f"Found {len(path_candidates)} new user-submitted host/path candidates:")
    for k, count in path_candidates:
        print(f"  {count:4d}  {k}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
