"""
Text report generator — prints a structured summary of the analysis to stdout
and optionally saves a plain-text report file.
"""

import os
from collections import defaultdict
from datetime import datetime
from typing import List

from .capture import PacketRecord
from .detector import Alert


def _severity_order(sev: str) -> int:
    return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(sev, 4)


def print_summary(packets: List[PacketRecord], alerts: List[Alert]) -> str:
    """Return a formatted summary string and also print it."""
    lines = []
    sep = "=" * 60

    lines.append(sep)
    lines.append("  NETWORK TRAFFIC ANALYSIS — REPORT")
    lines.append(sep)

    if packets:
        start = datetime.fromtimestamp(packets[0].timestamp)
        end = datetime.fromtimestamp(packets[-1].timestamp)
        duration = (packets[-1].timestamp - packets[0].timestamp) or 1

        # protocol breakdown
        proto_counts: dict = defaultdict(int)
        src_counts: dict = defaultdict(int)
        total_bytes = 0
        for pkt in packets:
            proto_counts[pkt.protocol] += 1
            src_counts[pkt.src_ip] += 1
            total_bytes += pkt.length

        lines.append(f"\n[+] Capture window : {start:%Y-%m-%d %H:%M:%S} -> {end:%H:%M:%S}")
        lines.append(f"[+] Duration       : {duration:.1f} s")
        lines.append(f"[+] Total packets  : {len(packets):,}")
        lines.append(f"[+] Total bytes    : {total_bytes:,}")
        lines.append(f"[+] Avg packet size: {total_bytes / len(packets):.1f} B")
        lines.append(f"[+] Avg packet rate: {len(packets) / duration:.1f} pkt/s")

        lines.append("\n[Protocol breakdown]")
        for proto, cnt in sorted(proto_counts.items(), key=lambda x: -x[1]):
            pct = cnt / len(packets) * 100
            lines.append(f"  {proto:<8} {cnt:>6,}  ({pct:.1f}%)")

        lines.append("\n[Top 5 source IPs]")
        for ip, cnt in sorted(src_counts.items(), key=lambda x: -x[1])[:5]:
            lines.append(f"  {ip:<20} {cnt:>6,} packets")

    else:
        lines.append("\n[!] No packets captured.")

    # alerts
    lines.append(f"\n{sep}")
    lines.append(f"  THREATS DETECTED: {len(alerts)}")
    lines.append(sep)
    if alerts:
        sorted_alerts = sorted(alerts, key=lambda a: (_severity_order(a.severity), a.timestamp))
        for i, alert in enumerate(sorted_alerts, 1):
            ts = datetime.fromtimestamp(alert.timestamp)
            lines.append(
                f"\n  [{i:02d}] [{alert.severity:8}] {alert.attack_type}")
            lines.append(f"       Time    : {ts:%H:%M:%S.%f}"[:34])
            lines.append(f"       Source  : {alert.src_ip}")
            lines.append(f"       Target  : {alert.dst_ip}")
            lines.append(f"       Detail  : {alert.detail}")
    else:
        lines.append("\n  No threats detected.")

    lines.append(f"\n{sep}\n")
    report = "\n".join(lines)
    print(report)
    return report


def save_report(text: str, output_path: str = "reports/analysis_report.txt"):
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"[+] Report saved to: {output_path}")
