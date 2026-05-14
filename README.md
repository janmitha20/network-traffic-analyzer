# Network Traffic Analyzer 🐍

A Python tool that **captures live network traffic**, **detects attacks in real time**, and **visualises results** with Matplotlib graphs — no Wireshark GUI required.

---

## Features

| Capability | Description |
|---|---|
| **Live capture** | Sniff packets on any interface via Scapy |
| **PCAP analysis** | Load `.pcap` / `.pcapng` files (Scapy or PyShark) |
| **DoS detection** | Flags sources exceeding a configurable packets-per-second rate |
| **Port scan detection** | Detects sequential multi-port probing within a time window |
| **SYN flood detection** | Catches half-open TCP connection floods |
| **ICMP flood detection** | Identifies ICMP echo-request floods |
| **ARP spoof / MITM detection** | Spots conflicting ARP replies indicating a MITM attack |
| **Matplotlib graphs** | 5 auto-generated charts saved to `reports/` |
| **Demo mode** | Runs without a network interface — uses synthetic attack data |

---

## How It Works

```
Step 1 — Capture       Step 2 — Analyse         Step 3 — Visualise
──────────────         ────────────────          ──────────────────
Scapy / PyShark   →    Detection algorithms  →   Matplotlib graphs
sniff packets          (DoS, Port Scan,           (traffic timeline,
from the wire          SYN Flood, ARP Spoof)       alert overlay, ...)
```

---

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

> **Note:** Scapy requires **WinPcap/Npcap** on Windows or `libpcap` on Linux/macOS for live capture.

### 2. Run the demo (no network access needed)

```bash
python main.py --demo
```

This generates synthetic traffic with injected DoS, port scan, SYN flood and ICMP flood attacks, runs all detectors, prints a report, and saves 5 graphs to `reports/`.

### 3. Analyse a PCAP file

```bash
python main.py --pcap samples/capture.pcap
```

### 4. Live capture (requires admin / root)

```bash
# Linux / macOS
sudo python main.py --live --interface eth0 --count 1000

# Windows (run as Administrator)
python main.py --live --interface "Wi-Fi" --count 1000
```

---

## Output

### Terminal report

```
============================================================
  NETWORK TRAFFIC ANALYSIS — REPORT
============================================================

[+] Capture window : 2024-01-15 14:30:00 → 14:31:00
[+] Duration       : 60.0 s
[+] Total packets  : 2,450
[+] Avg packet rate: 40.8 pkt/s

[Protocol breakdown]
  TCP       1,200  (49.0%)
  UDP         800  (32.7%)
  ICMP        350  (14.3%)

============================================================
  THREATS DETECTED: 4
============================================================
  [01] [CRITICAL ] DoS
       Source  : 10.0.0.99
       Target  : 192.168.1.1
       Detail  : 300 pkt/s (threshold=100)
  ...
```

### Generated graphs (`reports/`)

| File | Description |
|---|---|
| `traffic_over_time.png` | Packets/second bar chart with attack markers |
| `protocol_distribution.png` | TCP / UDP / ICMP breakdown pie chart |
| `top_talkers.png` | Top 10 source IPs by packet count |
| `alert_timeline.png` | Attack events plotted on a timeline |
| `packet_sizes.png` | Packet size histogram |

---

## Detection Thresholds (configurable)

```bash
python main.py --demo \
  --dos-pps 50 \          # flag sources > 50 pkt/s (default: 100)
  --scan-ports 15 \       # flag scanners probing > 15 ports (default: 20)
  --syn-threshold 30      # flag SYN floods > 30 SYNs/2s (default: 50)
```

---

## Project Structure

```
network-traffic-analyzer/
├── main.py               # Entry point — CLI argument parsing
├── src/
│   ├── capture.py        # Packet capture (Scapy / PyShark)
│   ├── detector.py       # Attack detection algorithms
│   ├── visualiser.py     # Matplotlib graph generation
│   ├── reporter.py       # Text report formatting
│   └── simulator.py      # Synthetic traffic generator (demo mode)
├── samples/              # Drop your .pcap files here
├── reports/              # Auto-generated graphs and text reports
└── requirements.txt
```

---

## Verification with Wireshark

To cross-check results:

1. Capture traffic with Wireshark: `File → Export → pcap`
2. Run: `python main.py --pcap <exported.pcap>`
3. Compare the tool's alerts against Wireshark's packet list

Useful Wireshark display filters for manual verification:

```
# High-rate traffic from one source
ip.src == 10.0.0.99

# SYN packets only
tcp.flags.syn == 1 && tcp.flags.ack == 0

# ARP replies
arp.opcode == 2

# ICMP echo requests
icmp.type == 8
```

---

## Requirements

- Python 3.9+
- [Scapy](https://scapy.net/) — packet capture and manipulation
- [PyShark](https://github.com/KimiNewt/pyshark) — pcap parsing via TShark
- [Matplotlib](https://matplotlib.org/) — graph generation
- Wireshark / TShark installed (for PyShark pcap loading)
- Admin/root privileges for live capture only

---

## License

MIT
