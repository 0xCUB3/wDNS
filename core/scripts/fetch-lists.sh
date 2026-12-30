#!/usr/bin/env bash
# Downloads the real lists the integration tests read into core/.cache/lists
# (gitignored). Run before `cargo test --release --test real_lists -- --ignored`.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)/.cache/lists"
mkdir -p "$DIR"
while read -r name url; do
    curl -sSfL --compressed -o "$DIR/$name.tmp" "$url"
    mv "$DIR/$name.tmp" "$DIR/$name"
    printf '%-28s %10s lines\n' "$name" "$(wc -l < "$DIR/$name" | tr -d ' ')"
done <<LISTS
hagezi-pro.adblock.txt https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt
hagezi-pro.wildcard.txt https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.txt
hagezi-ultimate.adblock.txt https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/ultimate.txt
hagezi-ultimate.onlydomains.txt https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate-onlydomains.txt
hagezi-ultimate.dnsmasq.txt https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/ultimate.txt
oisd-big.adblock.txt https://big.oisd.nl
oisd-big.dnsmasq.txt https://big.oisd.nl/dnsmasq2
stevenblack.hosts.txt https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
LISTS
