#!/usr/bin/env bash
set -euo pipefail

UNIT_NAME="wireshark-automation.service"
ENV_DST="/etc/default/wireshark-automation"
UNIT_DST="/etc/systemd/system/${UNIT_NAME}"
LOGROTATE_DST="/etc/logrotate.d/wireshark-automation"

echo "→ Uninstalling $UNIT_NAME"
sudo systemctl disable --now "$UNIT_NAME" || true
sudo rm -f "$UNIT_DST"
sudo systemctl daemon-reload
sudo rm -f "$ENV_DST" "$LOGROTATE_DST"
echo "✓ Removed unit, env, and logrotate entries"

