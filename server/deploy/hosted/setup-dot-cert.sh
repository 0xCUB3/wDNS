#!/usr/bin/env bash
# Issues and installs the wildcard DoT certificate for *.<DNS_HOST> via
# Cloudflare DNS-01 and reloads wdns-hosted on renewal. It names <DNS_HOST>
# too: a server autoscale.py adds uses it for DNS over HTTPS.
# Usage:
#   CF_Token=<cloudflare-dns-edit-token> ./setup-dot-cert.sh
# Optional env overrides:
#   DNS_HOST=d.wdns.app
#   CERT_DIR=/srv/wdns/hosted-certs
#   CONTAINER_NAME=wdns-hosted
set -euo pipefail

if [ -z "${CF_Token:-}" ]; then
    echo "error: CF_Token must be set to a DNS-edit-only Cloudflare API token." >&2
    exit 1
fi

DNS_HOST="${DNS_HOST:-d.wdns.app}"
CERT_DIR="${CERT_DIR:-/srv/wdns/hosted-certs}"
CONTAINER_NAME="${CONTAINER_NAME:-wdns-hosted}"

if command -v acme.sh >/dev/null 2>&1; then
    ACME_SH="$(command -v acme.sh)"
elif [ -x "$HOME/.acme.sh/acme.sh" ]; then
    ACME_SH="$HOME/.acme.sh/acme.sh"
else
    echo "error: acme.sh not found in PATH or \$HOME/.acme.sh/acme.sh." >&2
    exit 1
fi

mkdir -p "$CERT_DIR"
touch "$CERT_DIR/fullchain.pem" "$CERT_DIR/privkey.pem"
chmod 644 "$CERT_DIR/fullchain.pem"
chmod 600 "$CERT_DIR/privkey.pem"
if [ "$(id -u)" -eq 0 ]; then
    chown 10001:0 "$CERT_DIR/privkey.pem"
fi

export CF_Token
"$ACME_SH" --issue --dns dns_cf -d "*.$DNS_HOST" -d "$DNS_HOST"
"$ACME_SH" --install-cert -d "*.$DNS_HOST" \
    --fullchain-file "$CERT_DIR/fullchain.pem" \
    --key-file "$CERT_DIR/privkey.pem" \
    --reloadcmd "chown 10001:0 '$CERT_DIR/privkey.pem' && chmod 600 '$CERT_DIR/privkey.pem' && docker kill -s HUP $CONTAINER_NAME"

echo "Installed wildcard DoT cert for *.$DNS_HOST and $DNS_HOST into $CERT_DIR"
