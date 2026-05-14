"""
Traffic simulator — generates synthetic PacketRecords for demo / testing
without needing a live network interface or Wireshark capture.
"""

import random
import time
from typing import List

from .capture import PacketRecord


def _make_ip(prefix: str = None) -> str:
    if prefix:
        return f"{prefix}.{random.randint(1, 254)}"
    return ".".join(str(random.randint(1, 254)) for _ in range(4))


def generate_normal_traffic(
    count: int = 500,
    start_ts: float = None,
    duration: float = 30.0,
) -> List[PacketRecord]:
    """Simulate a baseline of normal mixed traffic."""
    if start_ts is None:
        start_ts = time.time() - duration
    packets = []
    ips = [_make_ip() for _ in range(20)]
    for i in range(count):
        ts = start_ts + (i / count) * duration
        src = random.choice(ips)
        dst = random.choice(ips)
        proto = random.choices(["TCP", "UDP", "ICMP", "OTHER"],
                               weights=[60, 25, 10, 5])[0]
        sport = random.randint(1024, 65535) if proto in ("TCP", "UDP") else 0
        dport = random.choice([80, 443, 22, 53, 8080, 3306, 5432,
                                random.randint(1, 1023)]) if proto in ("TCP", "UDP") else 0
        packets.append(PacketRecord(
            timestamp=ts,
            src_ip=src,
            dst_ip=dst,
            protocol=proto,
            length=random.randint(40, 1500),
            src_port=sport,
            dst_port=dport,
            flags="PA" if proto == "TCP" else "",
        ))
    return sorted(packets, key=lambda p: p.timestamp)


def inject_dos_attack(
    packets: List[PacketRecord],
    attacker_ip: str = "10.0.0.99",
    victim_ip: str = "192.168.1.1",
    attack_start: float = None,
    duration: float = 5.0,
    pps: int = 300,
) -> List[PacketRecord]:
    """Inject a DoS flood into an existing packet list."""
    if attack_start is None:
        attack_start = packets[len(packets) // 2].timestamp if packets else time.time()

    attack_packets = []
    for i in range(int(pps * duration)):
        ts = attack_start + i / pps
        attack_packets.append(PacketRecord(
            timestamp=ts,
            src_ip=attacker_ip,
            dst_ip=victim_ip,
            protocol="UDP",
            length=random.randint(60, 1024),
            src_port=random.randint(1024, 65535),
            dst_port=80,
        ))
    combined = packets + attack_packets
    return sorted(combined, key=lambda p: p.timestamp)


def inject_port_scan(
    packets: List[PacketRecord],
    scanner_ip: str = "10.0.0.50",
    target_ip: str = "192.168.1.100",
    scan_start: float = None,
    num_ports: int = 100,
) -> List[PacketRecord]:
    """Inject a sequential port scan."""
    if scan_start is None:
        scan_start = packets[len(packets) // 3].timestamp if packets else time.time()

    scan_packets = []
    ports = random.sample(range(1, 65535), num_ports)
    for i, port in enumerate(ports):
        scan_packets.append(PacketRecord(
            timestamp=scan_start + i * 0.05,
            src_ip=scanner_ip,
            dst_ip=target_ip,
            protocol="TCP",
            length=60,
            src_port=random.randint(40000, 65535),
            dst_port=port,
            flags="S",
        ))
    combined = packets + scan_packets
    return sorted(combined, key=lambda p: p.timestamp)


def inject_syn_flood(
    packets: List[PacketRecord],
    attacker_ip: str = "172.16.0.5",
    victim_ip: str = "192.168.1.50",
    flood_start: float = None,
    duration: float = 3.0,
    pps: int = 200,
) -> List[PacketRecord]:
    """Inject a SYN flood (no SYN-ACK responses)."""
    if flood_start is None:
        flood_start = packets[len(packets) // 4 * 3].timestamp if packets else time.time()

    flood_packets = []
    for i in range(int(pps * duration)):
        ts = flood_start + i / pps
        flood_packets.append(PacketRecord(
            timestamp=ts,
            src_ip=_make_ip("172.16"),  # spoofed sources
            dst_ip=victim_ip,
            protocol="TCP",
            length=60,
            src_port=random.randint(1024, 65535),
            dst_port=443,
            flags="S",
        ))
    combined = packets + flood_packets
    return sorted(combined, key=lambda p: p.timestamp)


def inject_icmp_flood(
    packets: List[PacketRecord],
    attacker_ip: str = "10.10.10.10",
    victim_ip: str = "192.168.1.200",
    flood_start: float = None,
    duration: float = 2.0,
    pps: int = 150,
) -> List[PacketRecord]:
    """Inject an ICMP ping flood."""
    if flood_start is None:
        flood_start = packets[len(packets) // 2 + 50].timestamp if packets else time.time()

    flood_packets = []
    for i in range(int(pps * duration)):
        ts = flood_start + i / pps
        flood_packets.append(PacketRecord(
            timestamp=ts,
            src_ip=attacker_ip,
            dst_ip=victim_ip,
            protocol="ICMP",
            length=84,
            src_port=0,
            dst_port=0,
        ))
    combined = packets + flood_packets
    return sorted(combined, key=lambda p: p.timestamp)


def full_demo_scenario(start_ts: float = None) -> List[PacketRecord]:
    """
    Build a complete demo dataset with normal traffic plus all attack types.
    """
    if start_ts is None:
        start_ts = time.time() - 60.0

    packets = generate_normal_traffic(count=800, start_ts=start_ts, duration=60.0)
    packets = inject_dos_attack(packets, attack_start=start_ts + 10)
    packets = inject_port_scan(packets, scan_start=start_ts + 20)
    packets = inject_syn_flood(packets, flood_start=start_ts + 35)
    packets = inject_icmp_flood(packets, flood_start=start_ts + 50)
    return packets
