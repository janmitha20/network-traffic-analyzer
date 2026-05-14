#!/usr/bin/env python3
"""
Network Traffic Analyzer — entry point.

Usage examples:
  # Run full demo (no root / admin required — uses synthetic data)
  python main.py --demo

  # Analyse a pcap file
  python main.py --pcap samples/capture.pcap

  # Live capture on interface eth0 (requires root / admin privileges)
  python main.py --live --interface eth0 --count 500
"""

import argparse
import sys
import time

from src.detector import ThreatEngine
from src.reporter import print_summary, save_report
from src.visualiser import generate_all_reports


def run_demo():
    from src.simulator import full_demo_scenario
    print("[*] Running demo scenario with synthetic traffic...")
    packets = full_demo_scenario(start_ts=time.time() - 60)
    print(f"[*] Generated {len(packets):,} packets (including injected attacks)")
    return packets


def run_pcap(filepath: str, use_pyshark: bool = False):
    if use_pyshark:
        from src.capture import load_pcap_pyshark
        print(f"[*] Loading {filepath} via PyShark...")
        return load_pcap_pyshark(filepath)
    else:
        from src.capture import load_pcap
        print(f"[*] Loading {filepath} via Scapy...")
        return load_pcap(filepath)


def run_live(interface: str, count: int, timeout: int, bpf: str):
    from src.capture import LiveCapture
    print(f"[*] Starting live capture on '{interface}' — capturing {count} packets...")
    print("    (Press Ctrl+C to stop early)\n")
    cap = LiveCapture(interface=interface, bpf_filter=bpf)
    try:
        packets = cap.capture_sync(count=count, timeout=timeout)
    except KeyboardInterrupt:
        packets = cap.packets
    print(f"[*] Captured {len(packets):,} packets")
    return packets


def main():
    parser = argparse.ArgumentParser(
        description="Network Traffic Analyzer — detects DoS, port scans, MITM and more"
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--demo", action="store_true",
                      help="Run with synthetic demo data (no network access needed)")
    mode.add_argument("--pcap", metavar="FILE",
                      help="Analyse a pcap/pcapng capture file")
    mode.add_argument("--live", action="store_true",
                      help="Live capture (requires admin/root privileges)")

    parser.add_argument("--interface", default=None,
                        help="Network interface for live capture (e.g. eth0, Wi-Fi)")
    parser.add_argument("--count", type=int, default=500,
                        help="Packets to capture in live mode (default: 500)")
    parser.add_argument("--timeout", type=int, default=60,
                        help="Live capture timeout in seconds (default: 60)")
    parser.add_argument("--bpf", default="ip",
                        help="BPF filter for live capture (default: 'ip')")
    parser.add_argument("--pyshark", action="store_true",
                        help="Use PyShark instead of Scapy for pcap loading")
    parser.add_argument("--no-graphs", action="store_true",
                        help="Skip generating Matplotlib graphs")
    parser.add_argument("--report-dir", default="reports",
                        help="Output directory for reports (default: reports/)")

    # Detection thresholds
    parser.add_argument("--dos-pps", type=int, default=100,
                        help="DoS packets-per-second threshold (default: 100)")
    parser.add_argument("--scan-ports", type=int, default=20,
                        help="Port scan unique-port threshold (default: 20)")
    parser.add_argument("--syn-threshold", type=int, default=50,
                        help="SYN flood SYN-count threshold (default: 50)")

    args = parser.parse_args()

    # ── Collect packets ───────────────────────────────────────────────────────
    if args.demo:
        packets = run_demo()
    elif args.pcap:
        packets = run_pcap(args.pcap, use_pyshark=args.pyshark)
    else:
        if not args.interface:
            parser.error("--live requires --interface <name>")
        packets = run_live(args.interface, args.count, args.timeout, args.bpf)

    if not packets:
        print("[!] No packets to analyse. Exiting.")
        sys.exit(1)

    # ── Detect threats ────────────────────────────────────────────────────────
    print("\n[*] Running threat detection engines...")
    engine = ThreatEngine(
        dos_pps=args.dos_pps,
        scan_ports=args.scan_ports,
        syn_threshold=args.syn_threshold,
    )
    alerts = engine.analyse(packets)

    # ── Report ────────────────────────────────────────────────────────────────
    report_text = print_summary(packets, alerts)
    save_report(report_text, output_path=f"{args.report_dir}/analysis_report.txt")

    # ── Visualise ─────────────────────────────────────────────────────────────
    if not args.no_graphs:
        print("[*] Generating visualisation graphs...")
        generate_all_reports(packets, alerts, report_dir=args.report_dir)


if __name__ == "__main__":
    main()
