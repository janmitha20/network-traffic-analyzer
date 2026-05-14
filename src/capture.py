"""
Packet capture module — wraps Scapy for live capture and PCAP file loading.
"""

import time
import threading
from collections import defaultdict
from typing import Callable, List, Optional

try:
    from scapy.all import sniff, rdpcap, IP, TCP, UDP, ICMP, ARP, Ether
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    import pyshark
    PYSHARK_AVAILABLE = True
except ImportError:
    PYSHARK_AVAILABLE = False


class PacketRecord:
    """Normalised representation of a captured packet."""

    def __init__(self, timestamp: float, src_ip: str, dst_ip: str,
                 protocol: str, length: int, src_port: int = 0, dst_port: int = 0,
                 flags: str = "", raw=None):
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.protocol = protocol
        self.length = length
        self.src_port = src_port
        self.dst_port = dst_port
        self.flags = flags
        self.raw = raw

    def __repr__(self):
        return (f"PacketRecord({self.protocol} {self.src_ip}:{self.src_port} "
                f"-> {self.dst_ip}:{self.dst_port} [{self.length}B])")


def _scapy_to_record(pkt) -> Optional[PacketRecord]:
    """Convert a Scapy packet into a PacketRecord."""
    if not pkt.haslayer(IP):
        return None
    ip = pkt[IP]
    protocol = "OTHER"
    src_port = dst_port = 0
    flags = ""

    if pkt.haslayer(TCP):
        layer = pkt[TCP]
        protocol = "TCP"
        src_port = layer.sport
        dst_port = layer.dport
        flags = str(layer.flags)
    elif pkt.haslayer(UDP):
        layer = pkt[UDP]
        protocol = "UDP"
        src_port = layer.sport
        dst_port = layer.dport
    elif pkt.haslayer(ICMP):
        protocol = "ICMP"

    return PacketRecord(
        timestamp=float(pkt.time),
        src_ip=ip.src,
        dst_ip=ip.dst,
        protocol=protocol,
        length=len(pkt),
        src_port=src_port,
        dst_port=dst_port,
        flags=flags,
        raw=pkt,
    )


class LiveCapture:
    """
    Captures packets live on a network interface using Scapy.
    Calls `on_packet` callback for each captured packet.
    """

    def __init__(self, interface: str = None, bpf_filter: str = "ip",
                 on_packet: Callable = None):
        if not SCAPY_AVAILABLE:
            raise RuntimeError("scapy is not installed. Run: pip install scapy")
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.on_packet = on_packet or (lambda p: None)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.packets: List[PacketRecord] = []

    def _handle(self, pkt):
        record = _scapy_to_record(pkt)
        if record:
            self.packets.append(record)
            self.on_packet(record)

    def start(self):
        """Start capture in a background thread."""
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        sniff(
            iface=self.interface,
            filter=self.bpf_filter,
            prn=self._handle,
            stop_filter=lambda _: self._stop_event.is_set(),
            store=False,
        )

    def stop(self):
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=3)

    def capture_sync(self, count: int = 100, timeout: int = 30) -> List[PacketRecord]:
        """Blocking capture — returns list of PacketRecords."""
        raw = sniff(
            iface=self.interface,
            filter=self.bpf_filter,
            count=count,
            timeout=timeout,
        )
        self.packets = [r for r in (_scapy_to_record(p) for p in raw) if r]
        return self.packets


def load_pcap(filepath: str) -> List[PacketRecord]:
    """Load packets from a .pcap / .pcapng file via Scapy."""
    if not SCAPY_AVAILABLE:
        raise RuntimeError("scapy is not installed. Run: pip install scapy")
    raw = rdpcap(filepath)
    return [r for r in (_scapy_to_record(p) for p in raw) if r]


def load_pcap_pyshark(filepath: str) -> List[PacketRecord]:
    """Load packets from a .pcap file via PyShark (more protocol support)."""
    if not PYSHARK_AVAILABLE:
        raise RuntimeError("pyshark is not installed. Run: pip install pyshark")
    cap = pyshark.FileCapture(filepath)
    records = []
    for pkt in cap:
        try:
            ts = float(pkt.sniff_timestamp)
            ip = pkt.ip
            proto = pkt.transport_layer or "OTHER"
            src_port = int(getattr(pkt[proto.lower()], "srcport", 0)) if proto != "OTHER" else 0
            dst_port = int(getattr(pkt[proto.lower()], "dstport", 0)) if proto != "OTHER" else 0
            records.append(PacketRecord(
                timestamp=ts,
                src_ip=ip.src,
                dst_ip=ip.dst,
                protocol=proto,
                length=int(pkt.length),
                src_port=src_port,
                dst_port=dst_port,
            ))
        except AttributeError:
            continue
    cap.close()
    return records
