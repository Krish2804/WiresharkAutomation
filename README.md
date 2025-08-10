# Wireshark Automation Script (Packet Sniffer) – Step 1

This is a minimal, real-time packet sniffer that:
- Captures live traffic with Scapy
- Prints a short live summary
- Saves a `.pcap` you can open in Wireshark
- Optionally exports a CSV summary

## Setup

### Kali / Linux
sudo apt update
sudo apt install -y python3-pip wireshark tshark
pip install -r requirements.txt

> Note: You may need to run with sudo for raw capture privileges.

### Windows
1) Install Python 3
2) Install **Npcap** (required for packet capture): https://nmap.org/npcap/
3) `pip install -r requirements.txt`
4) Run PowerShell/CMD as Administrator for capture permissions.

## Run

# List interfaces so you can pick one
python capture/sniffer.py

# Example: capture 50 packets on wlan0 with TCP or UDP only, save pcap + csv
sudo python capture/sniffer.py -i wlan0 -f "tcp or udp" -c 50 --csv outputs/capture.csv

# Example: continuous capture on eth0 until Ctrl+C
sudo python capture/sniffer.py -i eth0


## Step 2 – Filters, Rotation, Live Stats & Detections

New features:
- Auto interface detection (omit `-i` and it picks your default route iface)
- Preset profiles (`--profile web|dns|all`)
- Rotating PCAPs (`--rotate-seconds`, `--max-files`)
- Continuous CSV append (`--csv outputs/packets.csv`)
- Live stats every N seconds (`--stats-every`)
- Simple detections with alerts CSV:
  - DNS burst (many queries in short time)
  - Port-scan hint (many distinct TCP dest ports)

### Examples

**Auto-pick interface, Web profile, rotate every 60s, keep 5 files, stats every 15s**
```bash
sudo python capture/sniffer.py --profile web --rotate-seconds 60 --max-files 5 --stats-every 15 --csv outputs/packets.csv
```

DNS-focused capture with alerts tuned for noisy hosts

```bash
sudo python capture/sniffer.py --profile dns --dns-burst 50 --window 20 --alerts outputs/alerts.csv
```

All traffic, stop after 500 packets, write one PCAP
```bash
sudo python capture/sniffer.py --profile all -c 500 -o outputs/capture-session
```
# produces outputs/capture-session.pcap
Pick interface explicitly, rotate PCAP every 30s
```bash
sudo python capture/sniffer.py -i wlan0 --profile web --rotate-seconds 30 --csv outputs/web.csv
```

Viewing Outputs
Open rotating PCAPs in Wireshark:
Files look like: outputs/capture-<timestamp>-part000.pcap, ...-part001.pcap, etc.

Review alerts:
```bash
column -s, -t outputs/alerts.csv | less -S
```

Quick CSV preview:
```bash
head outputs/packets.csv
```
yaml

---

## Try it quickly (your wlan0)
- Basic rotating capture with live stats & CSV:
```bash
sudo python capture/sniffer.py --profile web --rotate-seconds 30 --stats-every 10 --csv outputs/packets.csv
```


## Step 3 – Advanced Detections + Report Generator

**New real-time alerts**
- **PORTSCAN_SYN**: many TCP SYNs to different destination ports from one source within a short window.
- **DNS_BURST**: many DNS queries from one source in a short window.
- **DNS_TUNNEL_HINT**: very long / high-entropy DNS query names (possible tunneling).
- **WEB_RPS_SPIKE**: high packet rate to ports 80/443 from one source.

**New CSV columns**: `tcp_flags`, `dns_qname` (for richer analysis & reports).

### Run with detections + rotation + stats
```bash
# Auto-pick interface, web profile, rotate every 60s, show stats, log CSV + alerts
sudo python capture/sniffer.py --profile web --rotate-seconds 60 --stats-every 15 \
  --csv outputs/packets.csv --alerts outputs/alerts.csv
```

Tune thresholds (defaults in brackets):

--window 10 (seconds)

--portscan-syn-ports 20

--dns-burst 30

--web-rps 200

Generate the report (Markdown + HTML)
```bash
python reports/generate_report.py --csv outputs/packets.csv --alerts outputs/alerts.csv
```

# Produces: outputs/report-YYYYMMDD-HHMMSS.md and .html
View PCAPs in Wireshark and open HTML in your browser.


---

## Quick test on your machine (wlan0)
1) Start a session and browse a couple of sites / do DNS lookups:
```bash
sudo python capture/sniffer.py -i wlan0 --profile all --rotate-seconds 30 \
  --csv outputs/packets.csv --alerts outputs/alerts.csv --stats-every 10
```

Stop after ~1–2 minutes (Ctrl+C).

Build the report:
```bash
python reports/generate_report.py --csv outputs/packets.csv --alerts outputs/alerts.csv
```
You’ll find outputs/report-*.md and .html.

## Step 4 – Live Dashboard (Streamlit)

This dashboard watches your CSV + alerts and shows live charts and tables.

### Install
```bash
pip install -r requirements.txt
```

Run the sniffer (separate terminal)
```bash
sudo python capture/sniffer.py --profile all --rotate-seconds 30 \
  --csv outputs/packets.csv --alerts outputs/alerts.csv --stats-every 10
```

Launch the dashboard
```bash
streamlit run dashboard/app.py
```

Open the local URL shown (usually http://localhost:8501).
Use the sidebar to change time window, auto-refresh, and CSV/alerts paths.

What you get

KPIs: total packets, unique sources/destinations, alert count
Protocol breakdown (bar)
Top destination ports (bar)
Top talkers (tables)
Traffic over time (line chart)
Recent packet table (last 200)
Alerts table (last 200)


## Step 5 – Packaging, systemd service, and rotation

### Quick CLI
Make it executable once:
```bash
chmod +x bin/wa bin/run_sniffer.sh bin/install_service.sh bin/uninstall_service.sh
```

Run capture / dashboard / report:
```bash
./bin/wa capture --profile all --rotate 60 --stats 10
./bin/wa dashboard
./bin/wa report
```

Install as a service (Linux/Kali)
From the project root:
```bash
sudo apt install -y logrotate
bash bin/install_service.sh         # auto-wires absolute paths
```

Check it:
```bash
sudo systemctl status wireshark-automation.service
sudo journalctl -u wireshark-automation.service -f
```

Edit settings (interface, thresholds, paths) here:
```bash
/etc/default/wireshark-automation
```

Then restart:
```bash
sudo systemctl restart wireshark-automation.service
```

Uninstall
```bash
bash bin/uninstall_service.sh
```

Log rotation
Installer adds /etc/logrotate.d/wireshark-automation:

rotates outputs/*.csv daily, keeps 7, compresses, uses copytruncate.

Windows note
Services are Linux-only here. On Windows, use the CLI:
```bash
.\bin\wa capture --profile all --rotate 60 --stats 10
```

(OR use NSSM / Task Scheduler if you want it to run in background.)


---

## How to try it now
1) From project root:
```bash
chmod +x bin/*.sh bin/wa
bash bin/install_service.sh
```

Generate traffic (browse a site).

Watch logs:
```bash
sudo journalctl -u wireshark-automation.service -f
```

Open dashboard in a new terminal:
```bash
./bin/wa dashboard
```
