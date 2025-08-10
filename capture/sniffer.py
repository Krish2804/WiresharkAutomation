#!/usr/bin/env python3
import argparse
import os
import sys
import signal
import time
import re
import subprocess
from datetime import datetime
from collections import defaultdict, deque

from scapy.all import sniff, AsyncSniffer, conf, get_if_list
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.dns import DNS, DNSQR
from scapy.utils import PcapWriter

import pandas as pd
from tabulate import tabulate
from math import log2

# =====================#
# Utilities & Helpers  #
# =====================#

def now_stamp():
    return datetime.now().strftime("%Y%m%d-%H%M%S")

def iso(ts=None):
    return datetime.fromtimestamp(ts if ts is not None else time.time()).isoformat(timespec="seconds")

def ensure_dir(path):
    if path:
        os.makedirs(path, exist_ok=True)

def resolve_outputs_dir():
    ensure_dir("outputs")
    return "outputs"

def detect_default_iface():
    """Detect active iface via default route."""
    try:
        out = subprocess.check_output(["ip", "route", "get", "1.1.1.1"], text=True)
        m = re.search(r"\bdev\s+(\S+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    try:
        return conf.iface
    except Exception:
        return None

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freqs = defaultdict(int)
    for ch in s:
        freqs[ch] += 1
    n = len(s)
    return -sum((c/n) * log2(c/n) for c in freqs.values())

def tcp_flag_string(pkt) -> str:
    if TCP in pkt:
        return pkt.sprintf("%TCP.flags%")  # e.g., "S", "SA", "PA"
    return ""

def dns_qname(pkt) -> str:
    try:
        if DNS in pkt and pkt[DNS].qd:
            q = pkt[DNS].qd
            name = q.qname
            if isinstance(name, bytes):
                name = name.decode("utf-8", "ignore")
            return name.rstrip(".").lower()
    except Exception:
        pass
    return ""

def packet_to_row(pkt):
    ts = datetime.fromtimestamp(float(pkt.time)).isoformat(timespec="seconds")

    # IP addresses (IPv4/IPv6)
    if IP in pkt:
        ip_src, ip_dst = pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        ip_src, ip_dst = pkt[IPv6].src, pkt[IPv6].dst
    else:
        ip_src = ip_dst = ""

    # Protocol/ports
    proto, sport, dport = "OTHER", "", ""
    if TCP in pkt:
        proto = "TCP"
        sport = getattr(pkt[TCP], "sport", "")
        dport = getattr(pkt[TCP], "dport", "")
    elif UDP in pkt:
        proto = "UDP"
        sport = getattr(pkt[UDP], "sport", "")
        dport = getattr(pkt[UDP], "dport", "")
    elif ICMP in pkt:
        proto = "ICMP"

    length = len(pkt)
    flags = tcp_flag_string(pkt)
    qname = dns_qname(pkt)

    return {
        "time": ts,
        "src": ip_src,
        "dst": ip_dst,
        "proto": proto,
        "sport": sport,
        "dport": dport,
        "length": length,
        "tcp_flags": flags,
        "dns_qname": qname,
    }

def list_interfaces():
    ifs = get_if_list()
    print("🔌 Available interfaces:")
    for i, name in enumerate(ifs, 1):
        print(f"  {i:>2}. {name}")
    return ifs

def build_filter(args):
    profiles = {
        "web": 'tcp port 80 or tcp port 443 or udp port 443',
        "dns": 'udp port 53 or tcp port 53',
        "all": 'tcp or udp or icmp or icmp6',
    }
    if args.filter:
        return args.filter
    if args.profile:
        return profiles.get(args.profile, None)
    return None  # no filter = everything

# ==================#
# Rotation Manager  #
# ==================#

class RotatingPcap:
    def __init__(self, base_path, rotate_seconds=0, max_files=5, sync=True):
        """
        base_path: base path WITHOUT extension when rotating
        """
        self.rotate_seconds = int(rotate_seconds or 0)
        self.max_files = int(max_files or 0)
        self.sync = bool(sync)

        base_dir = os.path.dirname(base_path)
        base_name = os.path.basename(base_path)
        if base_name.endswith(".pcap"):
            base_name = base_name[:-5]
        if not base_dir:
            base_dir = "outputs"
        ensure_dir(base_dir)
        self.base_dir = base_dir
        self.base_name = base_name

        self._writer = None
        self._current_path = None
        self._start_time = None
        self._part = 0
        self._written_files = deque()

    def _new_path(self):
        if self.rotate_seconds > 0:
            return os.path.join(self.base_dir, f"{self.base_name}-part{self._part:03d}.pcap")
        else:
            return os.path.join(self.base_dir, f"{self.base_name}.pcap")

    def _open_new_writer(self):
        if self._writer:
            try:
                self._writer.close()
            except Exception:
                pass
        self._current_path = self._new_path()
        self._writer = PcapWriter(self._current_path, append=False, sync=self.sync)
        if self.rotate_seconds > 0:
            self._written_files.append(self._current_path)
            self._prune_old_files()
        self._start_time = time.time()

    def _prune_old_files(self):
        if self.max_files and len(self._written_files) > self.max_files:
            to_delete = self._written_files.popleft()
            try:
                os.remove(to_delete)
                print(f"🧹 Removed old capture: {to_delete}")
            except Exception:
                pass

    def write(self, pkt):
        if not self._writer:
            self._open_new_writer()
        if self.rotate_seconds > 0 and (time.time() - self._start_time) >= self.rotate_seconds:
            self._part += 1
            self._open_new_writer()
        self._writer.write(pkt)

    def close(self):
        if self._writer:
            try:
                self._writer.close()
            except Exception:
                pass

# =================#
# Alerting logic   #
# =================#

class Detectors:
    """
    Real-time detectors:
      - DNS burst
      - SYN port-scan hint
      - DNS tunneling hint (long/entropy qnames)
      - Web RPS spike (80/443 packets per src)
    """
    def __init__(self, window_seconds=10, dns_burst=30, portscan_syn_ports=20,
                 web_rps=200, alerts_path=None, rps_ports=(80, 443)):
        self.window = int(window_seconds)
        self.dns_burst = int(dns_burst)
        self.portscan_syn_ports = int(portscan_syn_ports)
        self.web_rps = int(web_rps)
        self.rps_ports = set(rps_ports)
        self.alerts_path = alerts_path

        # rolling windows
        self._dns_events = defaultdict(deque)       # src -> deque[timestamps]
        self._syn_ports = defaultdict(dict)         # src -> {dport: last_seen_ts}
        self._web_events = defaultdict(deque)       # src -> deque[timestamps]
        self._last_alert = {}                       # (typ, key) -> ts (rate limit)

        self._ensure_alerts_file()

    def _ensure_alerts_file(self):
        if self.alerts_path:
            ensure_dir(os.path.dirname(self.alerts_path))
            if not os.path.exists(self.alerts_path):
                with open(self.alerts_path, "w", encoding="utf-8") as f:
                    f.write("time,type,src,details\n")

    def _purge_old_deque(self, dq):
        cutoff = time.time() - self.window
        while dq and dq[0] < cutoff:
            dq.popleft()

    def _purge_old_ports(self, ports_dict):
        cutoff = time.time() - self.window
        expired = [p for p, ts in ports_dict.items() if ts < cutoff]
        for p in expired:
            del ports_dict[p]

    def _rate_limit(self, typ, key, cooldown=10):
        k = (typ, key)
        now = time.time()
        last = self._last_alert.get(k, 0)
        if now - last >= cooldown:
            self._last_alert[k] = now
            return True
        return False

    def _log_alert(self, typ, src, details):
        line = f"{iso()},{typ},{src},{details}"
        print(f"🚨 ALERT: {line}")
        if self.alerts_path:
            with open(self.alerts_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")

    def on_packet(self, row, pkt):
        # DNS burst (client queries)
        if row["proto"] == "UDP" and str(row["dport"]) == "53":
            dq = self._dns_events[row["src"]]
            dq.append(time.time())
            self._purge_old_deque(dq)
            if len(dq) >= self.dns_burst and self._rate_limit("DNS_BURST", row["src"]):
                self._log_alert("DNS_BURST", row["src"], f"{len(dq)} queries in {self.window}s")

            # DNS tunnel hint (long/entropy-heavy qnames)
            qname = row.get("dns_qname") or ""
            if qname:
                labels = qname.split(".")
                max_label = max((len(x) for x in labels), default=0)
                ent = shannon_entropy(qname)
                if (len(qname) >= 60 or max_label >= 30 or ent >= 3.8) and self._rate_limit("DNS_TUNNEL_HINT", row["src"]):
                    self._log_alert("DNS_TUNNEL_HINT", row["src"], f"qname_len={len(qname)} max_label={max_label} entropy={ent:.2f} qname={qname[:80]}")

        # SYN port-scan hint (many distinct dest ports with SYN without ACK)
        if row["proto"] == "TCP" and row["dport"]:
            flags = (row.get("tcp_flags") or "")
            if "S" in flags and "A" not in flags:  # SYN but not ACK
                d = self._syn_ports[row["src"]]
                d[int(row["dport"])] = time.time()
                self._purge_old_ports(d)
                if len(d) >= self.portscan_syn_ports and self._rate_limit("PORTSCAN_SYN", row["src"]):
                    self._log_alert("PORTSCAN_SYN", row["src"], f"{len(d)} distinct SYN dports in {self.window}s")

        # Web RPS spike (packets to 80/443)
        if row["proto"] == "TCP" and row["dport"]:
            if int(row["dport"]) in self.rps_ports:
                dq = self._web_events[row["src"]]
                dq.append(time.time())
                self._purge_old_deque(dq)
                if len(dq) >= self.web_rps and self._rate_limit("WEB_RPS_SPIKE", row["src"]):
                    self._log_alert("WEB_RPS_SPIKE", row["src"], f"{len(dq)} web packets in {self.window}s")

# =================#
# Main sniffer     #
# =================#

def main():
    parser = argparse.ArgumentParser(
        description="Packet sniffer with Wireshark-ready PCAPs, CSV logging, rotation, live stats, and detections."
    )
    parser.add_argument("-i", "--interface", help="Interface (e.g., eth0, wlan0). If omitted, auto-detects.")
    parser.add_argument("-f", "--filter", default=None, help="BPF filter (e.g., 'tcp or udp', 'port 80').")
    parser.add_argument("--profile", choices=["web", "dns", "all"], help="Preset BPF profile.")
    parser.add_argument("-c", "--count", type=int, default=0, help="Stop after N packets (0 = run until Ctrl+C).")

    # Outputs
    parser.add_argument("-o", "--out", default=None,
                        help="Base output path (default: outputs/capture-<timestamp>). "
                             "If no rotation: '.pcap' appended. With rotation: '-partNN.pcap'.")
    parser.add_argument("--csv", default=None, help="CSV path to append packet summaries (e.g., outputs/packets.csv)")
    parser.add_argument("--alerts", default="outputs/alerts.csv", help="Alerts CSV path")

    # Rotation & stats
    parser.add_argument("--rotate-seconds", type=int, default=0, help="Rotate PCAP every N seconds (0 = off).")
    parser.add_argument("--max-files", type=int, default=5, help="Keep at most N rotated PCAP files (older are deleted).")
    parser.add_argument("--stats-every", type=int, default=10, help="Print live stats every N seconds (0 = off).")

    # Detection thresholds
    parser.add_argument("--window", type=int, default=10, help="Detection window in seconds.")
    parser.add_argument("--dns-burst", type=int, default=30, help="Alert if src sends >=N DNS queries in window.")
    parser.add_argument("--portscan-syn-ports", type=int, default=20, help="Alert if src hits >=N SYN dports in window.")
    parser.add_argument("--web-rps", type=int, default=200, help="Alert if src sends >=N web (80/443) packets in window.")

    args = parser.parse_args()

    outputs_dir = resolve_outputs_dir()

    # Interface
    iface = args.interface or detect_default_iface()
    if not iface:
        list_interfaces()
        print("\n❗ Could not auto-detect an interface. Use: -i <interface> (e.g., -i wlan0)")
        sys.exit(1)

    # Filter
    bpf = build_filter(args)
    base_name = args.out or os.path.join(outputs_dir, f"capture-{now_stamp()}")

    # Writers
    pcap = RotatingPcap(base_name, rotate_seconds=args.rotate_seconds, max_files=args.max_files, sync=True)

    # CSV header if needed (note: Step 3 adds tcp_flags, dns_qname)
    csv_path = args.csv
    if csv_path:
        ensure_dir(os.path.dirname(csv_path))
        if not os.path.exists(csv_path):
            with open(csv_path, "w", encoding="utf-8") as f:
                f.write("time,src,dst,proto,sport,dport,length,tcp_flags,dns_qname\n")

    # Detections
    detectors = Detectors(window_seconds=args.window,
                          dns_burst=args.dns_burst,
                          portscan_syn_ports=args.portscan_syn_ports,
                          web_rps=args.web_rps,
                          alerts_path=args.alerts)

    # Stats
    stats_every = int(args.stats_every or 0)
    last_stats = time.time()
    proto_counts = defaultdict(int)
    src_counts = defaultdict(int)
    dst_counts = defaultdict(int)
    total_packets = 0

    def print_stats(force=False):
        nonlocal last_stats
        if stats_every <= 0 and not force:
            return
        now = time.time()
        if not force and (now - last_stats) < stats_every:
            return
        last_stats = now

        proto_table = sorted(proto_counts.items(), key=lambda x: x[1], reverse=True)
        top_src = sorted(src_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        top_dst = sorted(dst_counts.items(), key=lambda x: x[1], reverse=True)[:5]

        print("\n📊 Live stats")
        if proto_table:
            print(tabulate(proto_table, headers=["Protocol", "Count"], tablefmt="github"))
        if top_src:
            print(tabulate(top_src, headers=["Top Src", "Packets"], tablefmt="github"))
        if top_dst:
            print(tabulate(top_dst, headers=["Top Dst", "Packets"], tablefmt="github"))
        print(f"Total packets: {total_packets}\n")

    def handle_pkt(pkt):
        nonlocal total_packets
        row = packet_to_row(pkt)
        total_packets += 1

        # Live line (brief)
        print(f"[{row['time']}] {row['proto']:>5} {row['src']}:{row['sport']} -> {row['dst']}:{row['dport']} "
              f"flags={row['tcp_flags']} len={row['length']} {('dns=' + row['dns_qname']) if row['dns_qname'] else ''}",
              flush=True)

        # Write PCAP
        pcap.write(pkt)

        # CSV append
        if csv_path:
            with open(csv_path, "a", encoding="utf-8") as f:
                f.write("{time},{src},{dst},{proto},{sport},{dport},{length},{tcp_flags},{dns_qname}\n".format(**row))

        # Update stats
        proto_counts[row["proto"]] += 1
        if row["src"]:
            src_counts[row["src"]] += 1
        if row["dst"]:
            dst_counts[row["dst"]] += 1

        # Detections
        detectors.on_packet(row, pkt)

        # Periodic stats print
        print_stats()

    # Banner
    print(f"🚀 Starting capture on: {iface}")
    if bpf:
        print(f"🧪 Filter: {bpf}")
    else:
        print("🧪 Filter: (none)")
    if args.rotate_seconds > 0:
        print(f"🔁 Rotating PCAP every {args.rotate_seconds}s (keeping {args.max_files} files max)")
    print(f"💾 Base PCAP path: {base_name}{'' if args.rotate_seconds > 0 else '.pcap'}")
    if csv_path:
        print(f"🧾 CSV append:     {csv_path}")
    print(f"🔔 Alerts file:     {args.alerts}")
    if stats_every > 0:
        print(f"📊 Live stats: every {stats_every}s")
    print(f"⏹  Stop: Ctrl+C (or -c N to stop after N packets)")

    try:
        if args.count and args.count > 0:
            sniff(iface=iface, filter=bpf, prn=handle_pkt, count=args.count, store=False)
        else:
            sniffer = AsyncSniffer(iface=iface, filter=bpf, prn=handle_pkt, store=False)
            sniffer.start()
            try:
                signal.pause()
            except KeyboardInterrupt:
                pass
            finally:
                sniffer.stop()
    except KeyboardInterrupt:
        pass
    finally:
        print_stats(force=True)
        pcap.close()
        print("👋 Done.")

if __name__ == "__main__":
    conf.verb = 0
    main()

