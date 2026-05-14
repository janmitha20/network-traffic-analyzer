"""
Visualisation module — generates traffic graphs and attack timelines with Matplotlib.
"""

import os
from collections import defaultdict
from typing import List, Optional

import matplotlib
matplotlib.use("Agg")  # headless / file output
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
from datetime import datetime

from .capture import PacketRecord
from .detector import Alert


# ── Colour palette ────────────────────────────────────────────────────────────
SEVERITY_COLORS = {
    "LOW": "#3498db",
    "MEDIUM": "#f39c12",
    "HIGH": "#e67e22",
    "CRITICAL": "#e74c3c",
}

PROTOCOL_COLORS = {
    "TCP": "#2ecc71",
    "UDP": "#3498db",
    "ICMP": "#e74c3c",
    "OTHER": "#95a5a6",
}


def _ts_to_dt(ts: float) -> datetime:
    return datetime.fromtimestamp(ts)


# ── Individual plot functions ─────────────────────────────────────────────────

def plot_traffic_over_time(
    packets: List[PacketRecord],
    bin_seconds: float = 1.0,
    output_path: str = "reports/traffic_over_time.png",
    alerts: Optional[List[Alert]] = None,
):
    """
    Bar chart of packets-per-second over the capture window.
    Attack alert timestamps are overlaid as vertical red lines.
    """
    if not packets:
        return

    start = packets[0].timestamp
    end = packets[-1].timestamp
    num_bins = max(1, int((end - start) / bin_seconds) + 1)

    bins = [0] * num_bins
    for pkt in packets:
        idx = min(int((pkt.timestamp - start) / bin_seconds), num_bins - 1)
        bins[idx] += 1

    times = [datetime.fromtimestamp(start + i * bin_seconds) for i in range(num_bins)]

    fig, ax = plt.subplots(figsize=(14, 5))
    ax.bar(times, bins, width=bin_seconds / 86400, color="#3498db", alpha=0.7,
           label="Packets/s")

    if alerts:
        plotted_labels = set()
        for alert in alerts:
            color = SEVERITY_COLORS.get(alert.severity, "red")
            label = f"{alert.attack_type} ({alert.severity})"
            ax.axvline(
                x=datetime.fromtimestamp(alert.timestamp),
                color=color,
                linewidth=1.5,
                linestyle="--",
                label=label if label not in plotted_labels else "_nolegend_",
                alpha=0.85,
            )
            plotted_labels.add(label)

    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
    fig.autofmt_xdate()
    ax.set_xlabel("Time")
    ax.set_ylabel("Packets per second")
    ax.set_title("Network Traffic Over Time")
    ax.legend(loc="upper right", fontsize=8)
    ax.grid(axis="y", alpha=0.3)

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    fig.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)
    print(f"[+] Saved: {output_path}")


def plot_protocol_distribution(
    packets: List[PacketRecord],
    output_path: str = "reports/protocol_distribution.png",
):
    """Pie chart showing the breakdown of TCP / UDP / ICMP / OTHER."""
    counts: dict = defaultdict(int)
    for pkt in packets:
        counts[pkt.protocol] += 1

    labels = list(counts.keys())
    sizes = [counts[l] for l in labels]
    colors = [PROTOCOL_COLORS.get(l, "#95a5a6") for l in labels]

    fig, ax = plt.subplots(figsize=(7, 7))
    wedges, texts, autotexts = ax.pie(
        sizes, labels=labels, colors=colors,
        autopct="%1.1f%%", startangle=140,
        textprops={"fontsize": 12},
    )
    ax.set_title("Protocol Distribution", fontsize=14)

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    fig.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)
    print(f"[+] Saved: {output_path}")


def plot_top_talkers(
    packets: List[PacketRecord],
    top_n: int = 10,
    output_path: str = "reports/top_talkers.png",
):
    """Horizontal bar chart of the top N source IPs by packet count."""
    counts: dict = defaultdict(int)
    for pkt in packets:
        counts[pkt.src_ip] += 1

    sorted_ips = sorted(counts.items(), key=lambda x: x[1], reverse=True)[:top_n]
    if not sorted_ips:
        return

    ips, pkts = zip(*sorted_ips)

    fig, ax = plt.subplots(figsize=(10, 5))
    bars = ax.barh(list(ips), list(pkts), color="#2ecc71")
    ax.invert_yaxis()
    ax.set_xlabel("Packet Count")
    ax.set_title(f"Top {top_n} Source IPs (Talkers)")
    ax.bar_label(bars, padding=3, fontsize=9)
    ax.grid(axis="x", alpha=0.3)

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    fig.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)
    print(f"[+] Saved: {output_path}")


def plot_alert_timeline(
    alerts: List[Alert],
    output_path: str = "reports/alert_timeline.png",
):
    """
    Scatter plot — each alert is a point on the timeline, colour-coded by severity.
    Y-axis encodes attack type, giving a quick overview of the threat landscape.
    """
    if not alerts:
        print("[-] No alerts to plot.")
        return

    attack_types = sorted({a.attack_type for a in alerts})
    type_to_y = {t: i for i, t in enumerate(attack_types)}

    fig, ax = plt.subplots(figsize=(14, max(4, len(attack_types) * 1.2)))

    for alert in alerts:
        color = SEVERITY_COLORS.get(alert.severity, "grey")
        x = datetime.fromtimestamp(alert.timestamp)
        y = type_to_y[alert.attack_type]
        ax.scatter(x, y, c=color, s=120, zorder=3, alpha=0.85)

    # legend for severity
    from matplotlib.lines import Line2D
    legend_elements = [
        Line2D([0], [0], marker="o", color="w", markerfacecolor=c,
               markersize=10, label=sev)
        for sev, c in SEVERITY_COLORS.items()
    ]
    ax.legend(handles=legend_elements, title="Severity", loc="upper right")

    ax.set_yticks(range(len(attack_types)))
    ax.set_yticklabels(attack_types)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
    fig.autofmt_xdate()
    ax.set_title("Detected Attack Timeline")
    ax.set_xlabel("Time")
    ax.grid(alpha=0.3)

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    fig.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)
    print(f"[+] Saved: {output_path}")


def plot_packet_size_distribution(
    packets: List[PacketRecord],
    output_path: str = "reports/packet_sizes.png",
):
    """Histogram of packet sizes — helps spot anomalous traffic."""
    sizes = [pkt.length for pkt in packets]
    if not sizes:
        return

    fig, ax = plt.subplots(figsize=(10, 5))
    ax.hist(sizes, bins=50, color="#9b59b6", edgecolor="white", alpha=0.8)
    ax.set_xlabel("Packet Size (bytes)")
    ax.set_ylabel("Frequency")
    ax.set_title("Packet Size Distribution")
    ax.grid(axis="y", alpha=0.3)

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    fig.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)
    print(f"[+] Saved: {output_path}")


def generate_all_reports(
    packets: List[PacketRecord],
    alerts: List[Alert],
    report_dir: str = "reports",
):
    """Generate the full set of visualisation reports."""
    os.makedirs(report_dir, exist_ok=True)
    plot_traffic_over_time(packets, alerts=alerts,
                           output_path=f"{report_dir}/traffic_over_time.png")
    plot_protocol_distribution(packets,
                               output_path=f"{report_dir}/protocol_distribution.png")
    plot_top_talkers(packets, output_path=f"{report_dir}/top_talkers.png")
    plot_alert_timeline(alerts, output_path=f"{report_dir}/alert_timeline.png")
    plot_packet_size_distribution(packets,
                                  output_path=f"{report_dir}/packet_sizes.png")
    print(f"\n[[OK]] All reports saved to '{report_dir}/'")
