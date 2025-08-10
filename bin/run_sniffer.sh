#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${PYTHON_BIN:-python3}"
SNIF="$ROOT_DIR/capture/sniffer.py"

# Environment-driven config (with sane defaults)
: "${WA_PROFILE:=all}"
: "${WA_IFACE:=}"            # optional
: "${WA_FILTER:=}"           # optional BPF
: "${WA_ROTATE_SECONDS:=60}"
: "${WA_MAX_FILES:=10}"
: "${WA_STATS_EVERY:=10}"
: "${WA_CSV_PATH:=$ROOT_DIR/outputs/packets.csv}"
: "${WA_ALERTS_PATH:=$ROOT_DIR/outputs/alerts.csv}"
: "${WA_WINDOW:=10}"
: "${WA_DNS_BURST:=30}"
: "${WA_PORTSCAN_SYN_PORTS:=20}"
: "${WA_WEB_RPS:=200}"

mkdir -p "$ROOT_DIR/outputs"

CMD=("$PY" "$SNIF" "--profile" "$WA_PROFILE" \
  "--rotate-seconds" "$WA_ROTATE_SECONDS" "--max-files" "$WA_MAX_FILES" \
  "--stats-every" "$WA_STATS_EVERY" "--csv" "$WA_CSV_PATH" "--alerts" "$WA_ALERTS_PATH" \
  "--window" "$WA_WINDOW" "--dns-burst" "$WA_DNS_BURST" \
  "--portscan-syn-ports" "$WA_PORTSCAN_SYN_PORTS" "--web-rps" "$WA_WEB_RPS")

[[ -n "$WA_IFACE"  ]] && CMD+=("-i" "$WA_IFACE")
[[ -n "$WA_FILTER" ]] && CMD+=("-f" "$WA_FILTER")

# Need root for raw capture
if [[ "$EUID" -ne 0 ]]; then exec sudo -E "${CMD[@]}"; else exec "${CMD[@]}"; fi

