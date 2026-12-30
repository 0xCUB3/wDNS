#!/usr/bin/env bash
# Sends an alert to the ntfy topic NTFY_TOPIC (subscribe in the ntfy app).
# Prints it instead when no topic is set.
set -euo pipefail
if [ -n "${NTFY_TOPIC:-}" ]; then
    curl -sf -H "Title: wDNS server" -d "$1" "https://ntfy.sh/$NTFY_TOPIC" >/dev/null
else
    echo "alert: $1"
fi
