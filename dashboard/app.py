#!/usr/bin/env python3
import os
import time
from datetime import datetime, timedelta

import pandas as pd
import streamlit as st

# --------- Config ---------
DEFAULT_CSV = "outputs/packets.csv"
DEFAULT_ALERTS = "outputs/alerts.csv"

st.set_page_config(page_title="Wireshark Automation — Live Dashboard", layout="wide")

# --------- Sidebar: Controls ---------
st.sidebar.title("⚙️ Controls")

csv_path = st.sidebar.text_input("Packets CSV path", DEFAULT_CSV)
alerts_path = st.sidebar.text_input("Alerts CSV path", DEFAULT_ALERTS)

time_window_label = st.sidebar.selectbox(
    "Time window",
    ["Last 5 min", "Last 15 min", "Last 60 min", "All"],
    index=1
)

auto_refresh = st.sidebar.checkbox("Auto-refresh", value=True)
refresh_sec = st.sidebar.number_input("Refresh every (seconds)", min_value=2, max_value=60, value=5, step=1)
st.sidebar.caption("Tip: Keep sniffer running with --csv outputs/packets.csv and --alerts outputs/alerts.csv")

# --------- Helpers ---------
def load_csv(path: str) -> pd.DataFrame:
    if not path or (not os.path.exists(path)):
        return pd.DataFrame()
    try:
        df = pd.read_csv(path)
        # Ensure expected columns exist
        for col in ["time","src","dst","proto","sport","dport","length"]:
            if col not in df.columns:
                df[col] = ""
        for col in ["tcp_flags","dns_qname"]:
            if col not in df.columns:
                df[col] = ""
        # Parse time if possible
        try:
            df["time"] = pd.to_datetime(df["time"])
        except Exception:
            pass
        return df
    except Exception as e:
        st.warning(f"Could not read {path}: {e}")
        return pd.DataFrame()

def filter_time(df: pd.DataFrame, label: str) -> pd.DataFrame:
    if df.empty or "time" not in df.columns or not pd.api.types.is_datetime64_any_dtype(df["time"]):
        return df
    if label == "All":
        return df
    now = datetime.now()
    minutes = {"Last 5 min": 5, "Last 15 min": 15, "Last 60 min": 60}.get(label, 15)
    cutoff = now - timedelta(minutes=minutes)
    return df[df["time"] >= cutoff]

def safe_int_series(s: pd.Series):
    return pd.to_numeric(s, errors="coerce").dropna().astype(int)

# --------- Data load ---------
df = load_csv(csv_path)
alerts = load_csv(alerts_path)

# --------- Header ---------
st.title("🧪 Wireshark Automation — Live Dashboard")

cols = st.columns([2, 1])
with cols[0]:
    st.write("Monitor live packet captures, protocol mix, top talkers, ports, and alerts in near real-time.")
with cols[1]:
    st.metric("Auto-refresh", "ON" if auto_refresh else "OFF")

# --------- Empty state ---------
if df.empty and alerts.empty:
    st.info(
        "No data yet. Start the sniffer and enable CSV/alerts:\n\n"
        "```bash\n"
        "sudo python capture/sniffer.py --profile all --rotate-seconds 30 \\\n"
        "  --csv outputs/packets.csv --alerts outputs/alerts.csv --stats-every 10\n"
        "```"
    )
else:
    # --------- Time filtering ---------
    df_view = filter_time(df.copy(), time_window_label)

    # --------- KPIs row ---------
    kpi1, kpi2, kpi3, kpi4 = st.columns(4)
    total_packets = len(df_view)
    unique_src = df_view["src"].nunique() if not df_view.empty else 0
    unique_dst = df_view["dst"].nunique() if not df_view.empty else 0
    total_alerts = len(alerts) if not alerts.empty else 0
    kpi1.metric("Packets (window)", f"{total_packets:,}")
    kpi2.metric("Unique Sources", f"{unique_src:,}")
    kpi3.metric("Unique Destinations", f"{unique_dst:,}")
    kpi4.metric("Total Alerts", f"{total_alerts:,}")

    # --------- Charts & Tables layout ---------
    col1, col2 = st.columns(2, gap="large")

    with col1:
        st.subheader("Protocol Breakdown")
        if not df_view.empty:
            proto_counts = df_view["proto"].value_counts().reset_index()
            proto_counts.columns = ["Protocol", "Count"]
            st.bar_chart(proto_counts.set_index("Protocol"))
        else:
            st.write("No data in selected window.")

        st.subheader("Top Destination Ports")
        if not df_view.empty and "dport" in df_view.columns:
            dport = safe_int_series(df_view["dport"])
            if not dport.empty:
                top_ports = dport.value_counts().head(10).reset_index()
                top_ports.columns = ["Port", "Packets"]
                st.bar_chart(top_ports.set_index("Port"))
            else:
                st.write("No numeric destination ports to display.")
        else:
            st.write("No port data available.")

    with col2:
        st.subheader("Top Talkers")
        if not df_view.empty:
            top_src = df_view["src"].value_counts().head(10).reset_index()
            top_src.columns = ["Source", "Packets"]
            st.write("**Top Sources**")
            st.dataframe(top_src, use_container_width=True, hide_index=True)

            top_dst = df_view["dst"].value_counts().head(10).reset_index()
            top_dst.columns = ["Destination", "Packets"]
            st.write("**Top Destinations**")
            st.dataframe(top_dst, use_container_width=True, hide_index=True)
        else:
            st.write("No talker data in selected window.")

    # --------- Time series ---------
    st.subheader("Traffic Over Time")
    if not df_view.empty and pd.api.types.is_datetime64_any_dtype(df_view["time"]):
        bin_seconds = 10 if "5" in time_window_label else 30 if "15" in time_window_label else 60
        df_view = df_view.set_index("time")
        ts = df_view.resample(f"{bin_seconds}S")["proto"].count().rename("packets")
        st.line_chart(ts)
    else:
        st.write("No time-indexed data available.")

    # --------- Recent packets table ---------
    st.subheader("Recent Packets (last 200)")
    if not df.empty:
        recent = df.tail(200)
        cols_to_show = [c for c in ["time","src","dst","proto","sport","dport","length","tcp_flags","dns_qname"] if c in recent.columns]
        st.dataframe(recent[cols_to_show], use_container_width=True, hide_index=True)
    else:
        st.write("No packets captured yet.")

    # --------- Alerts ---------
    st.subheader("Alerts")
    if not alerts.empty:
        st.caption("Newest last")
        st.dataframe(alerts.tail(200), use_container_width=True, hide_index=True)
    else:
        st.write("No alerts recorded.")

# --------- Footer / Refresh ---------
st.caption("Made for WiresharkAutomation — Streamlit dashboard")

# Auto-refresh loop (Streamlit ≥1.30 uses st.rerun)
if auto_refresh:
    time.sleep(int(refresh_sec))
    try:
        st.rerun()
    except Exception:
        # Fallback for very old Streamlit versions
        try:
            st.experimental_rerun()
        except Exception:
            pass

