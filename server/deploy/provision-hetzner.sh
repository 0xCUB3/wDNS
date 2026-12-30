#!/usr/bin/env bash
# Creates the wDNS backend host on Hetzner Cloud with the hcloud CLI
# (brew install hcloud; hcloud context create wdns, with an API token from
# the project's Security page). Rents a server: about EUR 12.49 a month for a
# CAX21, billed by the hour.
#   provision-hetzner.sh [name] [type] [location]
# Optional env overrides: WDNS_SSH_KEY, WDNS_ADMIN_CIDR, WDNS_FIREWALL.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
NAME="${1:-wdns-1}"
TYPE="${2:-cax21}"         # 4 Arm vCPUs, 8 GB
LOCATION="${3:-fsn1}"      # Falkenstein; hel1 is Helsinki
FIREWALL="${WDNS_FIREWALL:-wdns}"
KEY="${WDNS_SSH_KEY:-$HOME/.ssh/id_ed25519.pub}"
[ -f "$KEY" ] || { echo "error: SSH public key not found: $KEY" >&2; exit 1; }
if [ -n "${WDNS_ADMIN_CIDR:-}" ]; then
    ADMIN_CIDR="$WDNS_ADMIN_CIDR"
else
    ADMIN_IP="$(curl -sf --max-time 10 https://api.ipify.org)"
    [ -n "$ADMIN_IP" ] || { echo "error: could not detect admin IP; set WDNS_ADMIN_CIDR" >&2; exit 1; }
    ADMIN_CIDR="$ADMIN_IP/32"
fi

hcloud ssh-key describe wdns-admin >/dev/null 2>&1 || hcloud ssh-key create --name wdns-admin --public-key-from-file "$KEY"
if ! hcloud firewall describe "$FIREWALL" >/dev/null 2>&1; then
    hcloud firewall create --name "$FIREWALL"
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol tcp --port 80 --source-ips 0.0.0.0/0 --source-ips ::/0
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol tcp --port 443 --source-ips 0.0.0.0/0 --source-ips ::/0
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol udp --port 443 --source-ips 0.0.0.0/0 --source-ips ::/0
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol udp --port 53 --source-ips 0.0.0.0/0 --source-ips ::/0
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol tcp --port 53 --source-ips 0.0.0.0/0 --source-ips ::/0
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol tcp --port 853 --source-ips 0.0.0.0/0 --source-ips ::/0
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol tcp --port 22 --source-ips "$ADMIN_CIDR"
else
    echo "note: reusing existing firewall '$FIREWALL' (verify SSH rule allows $ADMIN_CIDR)" >&2
fi
hcloud server create --name "$NAME" --type "$TYPE" --location "$LOCATION" --image ubuntu-24.04 \
    --ssh-key wdns-admin --firewall "$FIREWALL" --user-data-from-file "$HERE/cloud-init.yaml"
hcloud server ip "$NAME"
