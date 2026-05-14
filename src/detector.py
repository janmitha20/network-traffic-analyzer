"""
Attack detection algorithms.

Detects:
  - DoS / DDoS  — high packet rate from one or many sources to a single target
  - Port Scan   — one source probing many ports on a target
  - MITM / ARP Spoof — conflicting ARP replies for the same IP
  - SYN Flood   — excessive TCP SYN packets without completing handshakes
  - ICMP Flood  — unusually high ICMP echo traffic
"""

from collections import defaultdict
from dataclasses import dataclass, field
from typing import List, Dict, Tuple
import time

from .capture import PacketRecord

try:
    from scapy.all import ARP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


# ── Alert data class ──────────────────────────────────────────────────────────

@dataclass
class Alert:
    attack_type: str
    severity: str          # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    src_ip: str
    dst_ip: str
    detail: str
    timestamp: float = field(default_factory=time.time)

    def __str__(self):
        return (f"[{self.severity}] {self.attack_type} | "
                f"{self.src_ip} -> {self.dst_ip} | {self.detail}")


# ── Individual detectors ──────────────────────────────────────────────────────

class DoSDetector:
    """
    Flags a source IP when its packet rate to any destination
    exceeds `pps_threshold` packets per second within a `window` second window.
    """

    def __init__(self, window: float = 1.0, pps_threshold: int = 100,
                 alert_cooldown: float = 2.0):
        self.window = window
        self.pps_threshold = pps_threshold
        self.alert_cooldown = alert_cooldown
        # {src_ip -> [(timestamp, dst_ip), ...]}
        self._log: Dict[str, List[Tuple[float, str]]] = defaultdict(list)
        # {src_ip -> last_alert_timestamp}
        self._last_alert: Dict[str, float] = {}

    def analyse(self, packets: List[PacketRecord]) -> List[Alert]:
        alerts = []
        for pkt in packets:
            bucket = self._log[pkt.src_ip]
            bucket.append((pkt.timestamp, pkt.dst_ip))
            cutoff = pkt.timestamp - self.window
            self._log[pkt.src_ip] = [(t, d) for t, d in bucket if t >= cutoff]

            rate = len(self._log[pkt.src_ip]) / self.window
            last = self._last_alert.get(pkt.src_ip, 0)
            if rate >= self.pps_threshold and (pkt.timestamp - last) >= self.alert_cooldown:
                dst_counts: Dict[str, int] = defaultdict(int)
                for _, d in self._log[pkt.src_ip]:
                    dst_counts[d] += 1
                top_dst = max(dst_counts, key=dst_counts.__getitem__)
                severity = "CRITICAL" if rate >= self.pps_threshold * 3 else "HIGH"
                alerts.append(Alert(
                    attack_type="DoS",
                    severity=severity,
                    src_ip=pkt.src_ip,
                    dst_ip=top_dst,
                    detail=f"{rate:.0f} pkt/s (threshold={self.pps_threshold})",
                    timestamp=pkt.timestamp,
                ))
                self._last_alert[pkt.src_ip] = pkt.timestamp
        return alerts


class PortScanDetector:
    """
    Flags when a single source contacts more than `port_threshold`
    distinct ports on the same destination within `window` seconds.
    """

    def __init__(self, window: float = 5.0, port_threshold: int = 20,
                 alert_cooldown: float = 5.0):
        self.window = window
        self.port_threshold = port_threshold
        self.alert_cooldown = alert_cooldown
        # {(src, dst) -> [(timestamp, port), ...]}
        self._log: Dict[Tuple[str, str], List[Tuple[float, int]]] = defaultdict(list)
        self._last_alert: Dict[Tuple[str, str], float] = {}

    def analyse(self, packets: List[PacketRecord]) -> List[Alert]:
        alerts = []
        for pkt in packets:
            if pkt.dst_port == 0:
                continue
            key = (pkt.src_ip, pkt.dst_ip)
            bucket = self._log[key]
            bucket.append((pkt.timestamp, pkt.dst_port))
            cutoff = pkt.timestamp - self.window
            self._log[key] = [(t, p) for t, p in bucket if t >= cutoff]

            unique_ports = {p for _, p in self._log[key]}
            last = self._last_alert.get(key, 0)
            if len(unique_ports) >= self.port_threshold and (pkt.timestamp - last) >= self.alert_cooldown:
                alerts.append(Alert(
                    attack_type="Port Scan",
                    severity="MEDIUM",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    detail=f"{len(unique_ports)} distinct ports probed in {self.window}s",
                    timestamp=pkt.timestamp,
                ))
                self._last_alert[key] = pkt.timestamp
        return alerts


class SYNFloodDetector:
    """
    Detects SYN floods: many SYN packets from a source with no matching
    SYN-ACK replies, indicating a half-open connection flood.
    """

    def __init__(self, window: float = 2.0, syn_threshold: int = 50,
                 alert_cooldown: float = 3.0):
        self.window = window
        self.syn_threshold = syn_threshold
        self.alert_cooldown = alert_cooldown
        self._syn_log: Dict[str, List[float]] = defaultdict(list)
        self._last_alert: Dict[str, float] = {}

    def analyse(self, packets: List[PacketRecord]) -> List[Alert]:
        alerts = []
        for pkt in packets:
            if pkt.protocol != "TCP":
                continue
            flags = str(pkt.flags).upper()
            if "S" in flags and "A" not in flags:
                bucket = self._syn_log[pkt.src_ip]
                bucket.append(pkt.timestamp)
                cutoff = pkt.timestamp - self.window
                self._syn_log[pkt.src_ip] = [t for t in bucket if t >= cutoff]
                count = len(self._syn_log[pkt.src_ip])
                last = self._last_alert.get(pkt.src_ip, 0)
                if count >= self.syn_threshold and (pkt.timestamp - last) >= self.alert_cooldown:
                    severity = "CRITICAL" if count >= self.syn_threshold * 2 else "HIGH"
                    alerts.append(Alert(
                        attack_type="SYN Flood",
                        severity=severity,
                        src_ip=pkt.src_ip,
                        dst_ip=pkt.dst_ip,
                        detail=f"{count} SYNs in {self.window}s (no ACK)",
                        timestamp=pkt.timestamp,
                    ))
                    self._last_alert[pkt.src_ip] = pkt.timestamp
        return alerts


class ICMPFloodDetector:
    """Flags ICMP echo-request floods."""

    def __init__(self, window: float = 1.0, pps_threshold: int = 50,
                 alert_cooldown: float = 2.0):
        self.window = window
        self.pps_threshold = pps_threshold
        self.alert_cooldown = alert_cooldown
        self._log: Dict[str, List[float]] = defaultdict(list)
        self._last_alert: Dict[str, float] = {}

    def analyse(self, packets: List[PacketRecord]) -> List[Alert]:
        alerts = []
        for pkt in packets:
            if pkt.protocol != "ICMP":
                continue
            bucket = self._log[pkt.src_ip]
            bucket.append(pkt.timestamp)
            cutoff = pkt.timestamp - self.window
            self._log[pkt.src_ip] = [t for t in bucket if t >= cutoff]
            rate = len(self._log[pkt.src_ip]) / self.window
            last = self._last_alert.get(pkt.src_ip, 0)
            if rate >= self.pps_threshold and (pkt.timestamp - last) >= self.alert_cooldown:
                alerts.append(Alert(
                    attack_type="ICMP Flood",
                    severity="HIGH",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    detail=f"{rate:.0f} ICMP/s (threshold={self.pps_threshold})",
                    timestamp=pkt.timestamp,
                ))
                self._last_alert[pkt.src_ip] = pkt.timestamp
        return alerts


class ARPSpoofDetector:
    """
    Detects ARP spoofing (MITM indicator):
    tracks the MAC address claimed for each IP and flags when it changes.
    Only works when raw Scapy packets are available in PacketRecord.raw.
    """

    def __init__(self):
        # {ip -> mac}
        self._arp_table: Dict[str, str] = {}

    def analyse(self, packets: List[PacketRecord]) -> List[Alert]:
        if not SCAPY_AVAILABLE:
            return []
        alerts = []
        for pkt in packets:
            if pkt.raw is None:
                continue
            try:
                arp = pkt.raw[ARP]
            except Exception:
                continue
            if arp.op != 2:  # only ARP replies
                continue
            ip = arp.psrc
            mac = arp.hwsrc
            known_mac = self._arp_table.get(ip)
            if known_mac and known_mac != mac:
                alerts.append(Alert(
                    attack_type="ARP Spoof (MITM)",
                    severity="CRITICAL",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    detail=(f"IP {ip} was {known_mac}, now claimed by {mac}"),
                    timestamp=pkt.timestamp,
                ))
            else:
                self._arp_table[ip] = mac
        return alerts


# ── Aggregator ────────────────────────────────────────────────────────────────

class ThreatEngine:
    """
    Runs all detectors against a list of packets and returns combined alerts.
    """

    def __init__(
        self,
        dos_window: float = 1.0,
        dos_pps: int = 100,
        scan_window: float = 5.0,
        scan_ports: int = 20,
        syn_window: float = 2.0,
        syn_threshold: int = 50,
        icmp_window: float = 1.0,
        icmp_pps: int = 50,
    ):
        self.detectors = [
            DoSDetector(window=dos_window, pps_threshold=dos_pps),
            PortScanDetector(window=scan_window, port_threshold=scan_ports),
            SYNFloodDetector(window=syn_window, syn_threshold=syn_threshold),
            ICMPFloodDetector(window=icmp_window, pps_threshold=icmp_pps),
            ARPSpoofDetector(),
        ]

    def analyse(self, packets: List[PacketRecord]) -> List[Alert]:
        alerts = []
        for detector in self.detectors:
            alerts.extend(detector.analyse(packets))
        return sorted(alerts, key=lambda a: a.timestamp)
