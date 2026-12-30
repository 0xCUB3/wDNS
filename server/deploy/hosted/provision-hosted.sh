#!/usr/bin/env bash
# Creates the wDNS Everywhere host on Hetzner Cloud with the hcloud CLI
# (brew install hcloud; hcloud context create wdns, with an API token from
# the project's Security page). Rents a server: about EUR 4 a month for a
# CAX11, billed by the hour.
#   provision-hosted.sh [name] [type] [location]
# Optional env overrides: WDNS_SSH_KEY, WDNS_ADMIN_CIDR, WDNS_FIREWALL.
# The firewall opens DNS (53) and DoT (853) to everyone, and 80 and 443 for
# Caddy. SSH is open only to the admin's address. The cloud-init here mirrors
# sysctl, SSH, and UFW hardening from ../cloud-init.yaml, leaving out PIR cron.
set -euo pipefail
NAME="${1:-wdns-hosted-1}"
TYPE="${2:-cax11}"         # 2 Arm vCPUs, 4 GB
LOCATION="${3:-fsn1}"      # Falkenstein; hel1 is Helsinki
FIREWALL="${WDNS_FIREWALL:-wdns-hosted}"
KEY="${WDNS_SSH_KEY:-$HOME/.ssh/id_ed25519.pub}"
[ -f "$KEY" ] || { echo "error: SSH public key not found: $KEY" >&2; exit 1; }
if [ -n "${WDNS_ADMIN_CIDR:-}" ]; then
    ADMIN_CIDR="$WDNS_ADMIN_CIDR"
else
    ADMIN_IP="$(curl -sf --max-time 10 https://api.ipify.org)"
    [ -n "$ADMIN_IP" ] || { echo "error: could not detect admin IP; set WDNS_ADMIN_CIDR" >&2; exit 1; }
    ADMIN_CIDR="$ADMIN_IP/32"
fi
USER_DATA="$(mktemp)"
trap 'rm -f "$USER_DATA"' EXIT
cat > "$USER_DATA" <<'EOF'
#cloud-config
package_update: true
package_upgrade: true
packages: [docker.io, docker-compose-v2, unattended-upgrades, ufw]
ssh_pwauth: false
write_files:
  - path: /etc/apt/apt.conf.d/20auto-upgrades
    content: |
      APT::Periodic::Update-Package-Lists "1";
      APT::Periodic::Unattended-Upgrade "1";
  - path: /etc/sysctl.d/99-wdns.conf
    content: |
      vm.swappiness = 10
      fs.file-max = 262144
      net.core.somaxconn = 4096
      net.core.netdev_max_backlog = 4096
      net.ipv4.tcp_max_syn_backlog = 4096
      net.core.rmem_max = 7500000
      net.core.wmem_max = 7500000
      net.core.rmem_default = 1048576
      net.core.wmem_default = 1048576
      net.ipv4.ip_local_port_range = 10240 65535
  - path: /etc/ssh/sshd_config.d/99-wdns.conf
    content: |
      PermitRootLogin prohibit-password
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      X11Forwarding no
runcmd:
  - sysctl --system
  - systemctl reload ssh || true
  - ufw default deny incoming
  - ufw default allow outgoing
  - ufw allow 22/tcp
  - ufw allow 53
  - ufw allow 80/tcp
  - ufw allow 443
  - ufw allow 853/tcp
  - ufw --force enable
  - systemctl enable --now docker
  - mkdir -p /srv/wdns-hosted/data/lists /srv/wdns-hosted/certs
  - chown -R 10001:10001 /srv/wdns-hosted/data
EOF

hcloud ssh-key describe wdns-admin >/dev/null 2>&1 || hcloud ssh-key create --name wdns-admin --public-key-from-file "$KEY"
if ! hcloud firewall describe "$FIREWALL" >/dev/null 2>&1; then
    hcloud firewall create --name "$FIREWALL"
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol tcp --port 53 --source-ips 0.0.0.0/0 --source-ips ::/0
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol udp --port 53 --source-ips 0.0.0.0/0 --source-ips ::/0
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol tcp --port 80 --source-ips 0.0.0.0/0 --source-ips ::/0
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol tcp --port 443 --source-ips 0.0.0.0/0 --source-ips ::/0
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol udp --port 443 --source-ips 0.0.0.0/0 --source-ips ::/0
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol tcp --port 853 --source-ips 0.0.0.0/0 --source-ips ::/0
    hcloud firewall add-rule "$FIREWALL" --direction in --protocol tcp --port 22 --source-ips "$ADMIN_CIDR"
else
    echo "note: reusing existing firewall '$FIREWALL' (verify SSH rule allows $ADMIN_CIDR)" >&2
fi
hcloud server create --name "$NAME" --type "$TYPE" --location "$LOCATION" --image ubuntu-24.04 \
    --ssh-key wdns-admin --firewall "$FIREWALL" --user-data-from-file "$USER_DATA"
hcloud server ip "$NAME"
