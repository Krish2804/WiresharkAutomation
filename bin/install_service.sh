#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNIT_NAME="wireshark-automation.service"
ENV_DST="/etc/default/wireshark-automation"
UNIT_DST="/etc/systemd/system/${UNIT_NAME}"
LOGROTATE_DST="/etc/logrotate.d/wireshark-automation"

echo "→ Installing service for project at: $PROJECT_DIR"

# 1) Write default env file if missing
if [[ ! -f "$ENV_DST" ]]; then
  sudo tee "$ENV_DST" >/dev/null <<'EOF'
# ============================
# WiresharkAutomation settings
# ============================
# Leave WA_IFACE empty to auto-detect the default route interface.
WA_IFACE=
# Choose profile: all | web | dns  (ignored if WA_FILTER is set)
WA_PROFILE=all
# Optional custom BPF filter (overrides profile if set)
WA_FILTER=
# Rotation & stats
WA_ROTATE_SECONDS=60
WA_MAX_FILES=10
WA_STATS_EVERY=10
# Detection thresholds
WA_WINDOW=10
WA_DNS_BURST=30
WA_PORTSCAN_SYN_PORTS=20
WA_WEB_RPS=200
# Outputs (defaults set by run_sniffer.sh if left empty)
WA_CSV_PATH=
WA_ALERTS_PATH=
EOF
  echo "✓ Wrote $ENV_DST"
else
  echo "ℹ Using existing $ENV_DST (edit to modify settings)"
fi

# 2) Write systemd unit (render with absolute paths)
sudo tee "$UNIT_DST" >/dev/null <<EOF
[Unit]
Description=WiresharkAutomation Packet Sniffer
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$PROJECT_DIR
EnvironmentFile=$ENV_DST
ExecStart=$PROJECT_DIR/bin/run_sniffer.sh
Restart=always
RestartSec=5

# Hardening
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ProtectHome=no
ReadWritePaths=$PROJECT_DIR/outputs
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
EOF
echo "✓ Wrote $UNIT_DST"

# 3) Ensure outputs dir exists
mkdir -p "$PROJECT_DIR/outputs"

# 4) Reload + enable + start
sudo systemctl daemon-reload
sudo systemctl enable --now "$UNIT_NAME"
echo "✓ Enabled and started $UNIT_NAME"

# 5) Logrotate for CSV/alerts
if ! command -v logrotate >/dev/null 2>&1; then
  echo "ℹ Installing logrotate..."
  sudo apt-get update -y && sudo apt-get install -y logrotate
fi
sudo tee "$LOGROTATE_DST" >/dev/null <<EOF
$PROJECT_DIR/outputs/*.csv {
  daily
  rotate 7
  compress
  missingok
  notifempty
  copytruncate
}
EOF
echo "✓ Wrote $LOGROTATE_DST"

echo ""
echo "Manage the service with:"
echo "  sudo systemctl status $UNIT_NAME"
echo "  sudo journalctl -u $UNIT_NAME -f"
echo "Edit settings in: $ENV_DST  (then: sudo systemctl restart $UNIT_NAME)"

