#!/usr/bin/env python3
"""
CodeAlpha Cyber Security Internship — Task 1: Basic Network Sniffer
Author: Narendra Vijay Borhade (Student ID: CA/DF1/437829)

Features:
  - Live packet capture via Scapy (with raw socket fallback on Linux)
  - Offline PCAP file parser (pure Python, zero external dependencies)
  - Realistic traffic simulator (--simulate) for safe offline demos & testing
  - Protocol decoding: Ethernet, IPv4, TCP (with flags), UDP, ICMP, DNS, HTTP, TLS, ARP
  - Payload inspection (ASCII + Hex preview) & security anomaly detection
    (cleartext HTTP credentials, suspicious DNS queries, SYN flood/scan bursts)
  - Export session reports to JSON, CSV, and Markdown (--export-json, --export-csv, --export-md)
"""

from __future__ import annotations

import argparse
import csv
import datetime
import json
import os
import random
import re
import socket
import struct
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

# Optional Scapy import for live sniffing
try:
    from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, Raw, sniff  # type: ignore

    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False

# ANSI colors (auto-disabled if not a TTY or --no-color)
class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    MAGENTA = "\033[95m"
    DIM = "\033[2m"

    @classmethod
    def disable(cls) -> None:
        for attr in ("RESET", "BOLD", "CYAN", "GREEN", "YELLOW", "RED", "MAGENTA", "DIM"):
            setattr(cls, attr, "")


@dataclass
class CapturedPacket:
    packet_id: int
    timestamp: str
    protocol: str
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    length: int
    tcp_flags: str = ""
    info: str = ""
    payload_ascii: str = ""
    payload_hex: str = ""
    alerts: List[str] = field(default_factory=list)


SUSPICIOUS_PATTERNS = [
    (re.compile(r"(password|passwd|pwd|secret|token)\s*[:=]\s*\S+", re.I), "CLEARTEXT_CREDENTIAL"),
    (re.compile(r"Authorization:\s*Basic\s+[A-Za-z0-9+/=]+", re.I), "HTTP_BASIC_AUTH"),
    (re.compile(r"(UNION\s+SELECT|OR\s+'1'='1'|<script>|\.\./\.\./)", re.I), "SUSPICIOUS_WEB_PAYLOAD"),
]

TCP_FLAG_MAP = [
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
]


def decode_tcp_flags(flags_int: int) -> str:
    return ",".join(name for bit, name in TCP_FLAG_MAP if flags_int & bit) or "NONE"


def sanitize_ascii(raw: bytes, max_len: int = 120) -> str:
    if not raw:
        return ""
    snippet = raw[:max_len]
    text = "".join(chr(b) if 32 <= b <= 126 else "." for b in snippet)
    return text + ("..." if len(raw) > max_len else "")


def to_hex_preview(raw: bytes, max_len: int = 32) -> str:
    if not raw:
        return ""
    snippet = raw[:max_len]
    return " ".join(f"{b:02x}" for b in snippet) + (" ..." if len(raw) > max_len else "")


def inspect_payload_for_alerts(protocol: str, payload_bytes: bytes, dst_port: Optional[int]) -> List[str]:
    alerts: List[str] = []
    if not payload_bytes:
        return alerts
    decoded = payload_bytes.decode("utf-8", errors="ignore")
    for pattern, tag in SUSPICIOUS_PATTERNS:
        if pattern.search(decoded):
            alerts.append(tag)
    if protocol == "DNS" and len(decoded) > 65:
        alerts.append("LONG_DNS_QUERY_POSSIBLE_TUNNEL")
    if dst_port in (23, 21) and len(payload_bytes) > 0:
        alerts.append("INSECURE_CLEARTEXT_PROTOCOL")
    return alerts


class PacketAnalyzer:
    def __init__(
        self,
        proto_filter: Optional[str] = None,
        ip_filter: Optional[str] = None,
        port_filter: Optional[int] = None,
        show_hex: bool = False,
    ) -> None:
        self.proto_filter = proto_filter.upper() if proto_filter else None
        self.ip_filter = ip_filter
        self.port_filter = port_filter
        self.show_hex = show_hex
        self.packets: List[CapturedPacket] = []
        self.syn_counter: Counter[str] = Counter()

    def matches_filter(self, pkt: CapturedPacket) -> bool:
        if self.proto_filter and pkt.protocol.upper() != self.proto_filter:
            return False
        if self.ip_filter and self.ip_filter not in (pkt.src_ip, pkt.dst_ip):
            return False
        if self.port_filter is not None and self.port_filter not in (pkt.src_port, pkt.dst_port):
            return False
        return True

    def record(self, pkt: CapturedPacket) -> bool:
        if pkt.tcp_flags == "SYN":
            self.syn_counter[pkt.src_ip] += 1
            if self.syn_counter[pkt.src_ip] >= 5:
                pkt.alerts.append("HIGH_SYN_RATE_POSSIBLE_SCAN")
        if not self.matches_filter(pkt):
            return False
        self.packets.append(pkt)
        self.print_packet(pkt)
        return True

    def print_packet(self, pkt: CapturedPacket) -> None:
        proto_color = {
            "TCP": Colors.CYAN,
            "HTTP": Colors.GREEN,
            "TLS": Colors.MAGENTA,
            "UDP": Colors.YELLOW,
            "DNS": Colors.YELLOW,
            "ICMP": Colors.MAGENTA,
            "ARP": Colors.DIM,
        }.get(pkt.protocol, Colors.CYAN)

        src = f"{pkt.src_ip}:{pkt.src_port}" if pkt.src_port is not None else pkt.src_ip
        dst = f"{pkt.dst_ip}:{pkt.dst_port}" if pkt.dst_port is not None else pkt.dst_ip
        flags_str = f" [{pkt.tcp_flags}]" if pkt.tcp_flags else ""

        print(
            f"{Colors.DIM}#{pkt.packet_id:03d} {pkt.timestamp}{Colors.RESET} "
            f"{proto_color}{Colors.BOLD}{pkt.protocol:<5}{Colors.RESET} "
            f"{src:<21} -> {dst:<21} "
            f"len={pkt.length:<4}{flags_str} {pkt.info}"
        )
        if pkt.payload_ascii:
            print(f"      {Colors.DIM}Payload (ASCII):{Colors.RESET} {pkt.payload_ascii}")
        if self.show_hex and pkt.payload_hex:
            print(f"      {Colors.DIM}Payload (HEX)  :{Colors.RESET} {pkt.payload_hex}")
        if pkt.alerts:
            alert_str = ", ".join(pkt.alerts)
            print(f"      {Colors.RED}{Colors.BOLD}[!] ALERT: {alert_str}{Colors.RESET}")

    def summary(self) -> Dict[str, Any]:
        proto_counts = Counter(p.protocol for p in self.packets)
        src_counts = Counter(p.src_ip for p in self.packets)
        dst_counts = Counter(p.dst_ip for p in self.packets)
        alert_counts = Counter(a for p in self.packets for a in p.alerts)
        total_bytes = sum(p.length for p in self.packets)
        return {
            "total_packets": len(self.packets),
            "total_bytes": total_bytes,
            "protocols": dict(proto_counts.most_common()),
            "top_sources": src_counts.most_common(5),
            "top_destinations": dst_counts.most_common(5),
            "alerts": dict(alert_counts.most_common()),
        }

    def print_summary(self) -> None:
        s = self.summary()
        print(f"\n{Colors.BOLD}{'=' * 74}")
        print(" CAPTURE SESSION SUMMARY")
        print(f"{'=' * 74}{Colors.RESET}")
        print(f" Total Packets Captured : {s['total_packets']}")
        print(f" Total Bytes Observed   : {s['total_bytes']:,} bytes")
        print(f" Protocol Breakdown     : {', '.join(f'{k}={v}' for k, v in s['protocols'].items()) or 'None'}")
        print(f" Top Source IPs         : {', '.join(f'{ip} ({c})' for ip, c in s['top_sources']) or 'None'}")
        if s["alerts"]:
            print(f" {Colors.RED}Security Alerts Raised : {', '.join(f'{k}={v}' for k, v in s['alerts'].items())}{Colors.RESET}")
        else:
            print(f" {Colors.GREEN}Security Alerts Raised : 0 (clean traffic){Colors.RESET}")
        print(f"{Colors.BOLD}{'=' * 74}{Colors.RESET}\n")

    def export_json(self, path: str) -> None:
        data = {
            "generated_at": datetime.datetime.now().isoformat(),
            "summary": self.summary(),
            "packets": [asdict(p) for p in self.packets],
        }
        Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")
        print(f"[+] Exported JSON report -> {path}")

    def export_csv(self, path: str) -> None:
        fieldnames = [
            "packet_id", "timestamp", "protocol", "src_ip", "src_port",
            "dst_ip", "dst_port", "length", "tcp_flags", "info", "payload_ascii", "alerts",
        ]
        with open(path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for p in self.packets:
                row = asdict(p)
                row.pop("payload_hex", None)
                row["alerts"] = ";".join(p.alerts)
                writer.writerow(row)
        print(f"[+] Exported CSV report  -> {path}")

    def export_markdown(self, path: str) -> None:
        s = self.summary()
        lines = [
            "# Network Sniffer Capture Report",
            "",
            f"- **Generated:** {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"- **Total Packets:** {s['total_packets']}",
            f"- **Total Bytes:** {s['total_bytes']:,}",
            f"- **Protocols:** {', '.join(f'{k}: {v}' for k, v in s['protocols'].items()) or 'None'}",
            "",
            "## Captured Packets",
            "",
            "| # | Time | Protocol | Source | Destination | Length | Flags | Info | Alerts |",
            "|---:|---|---|---|---|---:|---|---|---|",
        ]
        for p in self.packets:
            src = f"{p.src_ip}:{p.src_port}" if p.src_port is not None else p.src_ip
            dst = f"{p.dst_ip}:{p.dst_port}" if p.dst_port is not None else p.dst_ip
            alerts = ", ".join(p.alerts) if p.alerts else "-"
            info_clean = p.info.replace("|", "/")
            lines.append(
                f"| {p.packet_id} | {p.timestamp} | {p.protocol} | `{src}` | `{dst}` | {p.length} | {p.tcp_flags or '-'} | {info_clean} | {alerts} |"
            )
        Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"[+] Exported MD report   -> {path}")


def parse_ipv4_frame(frame: bytes, pkt_id: int, ts_str: str) -> Optional[CapturedPacket]:
    """Pure-Python Ethernet + IPv4 + TCP/UDP/ICMP parser (used by raw socket & PCAP)."""
    if len(frame) < 34:
        return None
    eth_proto = struct.unpack("!H", frame[12:14])[0]
    if eth_proto == 0x0806 and len(frame) >= 42:
        src_ip = socket.inet_ntoa(frame[28:32])
        dst_ip = socket.inet_ntoa(frame[38:42])
        op = struct.unpack("!H", frame[20:22])[0]
        return CapturedPacket(
            packet_id=pkt_id,
            timestamp=ts_str,
            protocol="ARP",
            src_ip=src_ip,
            src_port=None,
            dst_ip=dst_ip,
            dst_port=None,
            length=len(frame),
            info="ARP Request" if op == 1 else "ARP Reply",
        )
    if eth_proto != 0x0800:
        return None

    ip_header = frame[14:]
    ihl = (ip_header[0] & 0x0F) * 4
    proto_num = ip_header[9]
    src_ip = socket.inet_ntoa(ip_header[12:16])
    dst_ip = socket.inet_ntoa(ip_header[16:20])
    transport = ip_header[ihl:]

    if proto_num == 6 and len(transport) >= 20:
        src_port, dst_port, _seq, _ack, offset_flags = struct.unpack("!HHLLH", transport[:14])
        tcp_hdr_len = ((offset_flags >> 12) & 0x0F) * 4
        flags = decode_tcp_flags(offset_flags & 0x3F)
        payload = transport[tcp_hdr_len:]
        protocol = "HTTP" if 80 in (src_port, dst_port) or 8080 in (src_port, dst_port) else (
            "TLS" if 443 in (src_port, dst_port) else "TCP"
        )
        alerts = inspect_payload_for_alerts(protocol, payload, dst_port)
        return CapturedPacket(
            packet_id=pkt_id,
            timestamp=ts_str,
            protocol=protocol,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            length=len(frame),
            tcp_flags=flags,
            info=f"TCP stream ({len(payload)}B payload)",
            payload_ascii=sanitize_ascii(payload),
            payload_hex=to_hex_preview(payload),
            alerts=alerts,
        )

    if proto_num == 17 and len(transport) >= 8:
        src_port, dst_port, _ulen, _csum = struct.unpack("!HHHH", transport[:8])
        payload = transport[8:]
        protocol = "DNS" if 53 in (src_port, dst_port) else "UDP"
        alerts = inspect_payload_for_alerts(protocol, payload, dst_port)
        return CapturedPacket(
            packet_id=pkt_id,
            timestamp=ts_str,
            protocol=protocol,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            length=len(frame),
            info=f"{protocol} datagram ({len(payload)}B payload)",
            payload_ascii=sanitize_ascii(payload),
            payload_hex=to_hex_preview(payload),
            alerts=alerts,
        )

    if proto_num == 1 and len(transport) >= 4:
        icmp_type, icmp_code = struct.unpack("!BB", transport[:2])
        payload = transport[8:]
        kind = {8: "Echo Request (Ping)", 0: "Echo Reply", 3: "Destination Unreachable"}.get(
            icmp_type, f"Type {icmp_type}"
        )
        return CapturedPacket(
            packet_id=pkt_id,
            timestamp=ts_str,
            protocol="ICMP",
            src_ip=src_ip,
            src_port=None,
            dst_ip=dst_ip,
            dst_port=None,
            length=len(frame),
            info=f"{kind} (code={icmp_code})",
            payload_ascii=sanitize_ascii(payload),
            payload_hex=to_hex_preview(payload),
        )

    return None


def sniff_pcap(pcap_path: str, analyzer: PacketAnalyzer, max_count: int) -> None:
    """Read a standard libpcap (.pcap) file without external libraries."""
    raw = Path(pcap_path).read_bytes()
    if len(raw) < 24:
        raise ValueError("Invalid PCAP file: too short.")
    magic = raw[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    offset = 24
    pkt_id = 0
    while offset + 16 <= len(raw):
        ts_sec, ts_usec, incl_len, _orig_len = struct.unpack(f"{endian}IIII", raw[offset : offset + 16])
        offset += 16
        frame = raw[offset : offset + incl_len]
        offset += incl_len
        pkt_id += 1
        ts_str = datetime.datetime.fromtimestamp(ts_sec + ts_usec / 1e6).strftime("%H:%M:%S.%f")[:-3]
        pkt = parse_ipv4_frame(frame, pkt_id, ts_str)
        if pkt:
            analyzer.record(pkt)
            if max_count and len(analyzer.packets) >= max_count:
                break


def sniff_live_scapy(analyzer: PacketAnalyzer, interface: Optional[str], count: int) -> None:
    pkt_counter = [0]

    def handle(scapy_pkt: Any) -> None:
        pkt_counter[0] += 1
        ts_str = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        raw_bytes = bytes(scapy_pkt[Raw].load) if scapy_pkt.haslayer(Raw) else b""

        if scapy_pkt.haslayer(ARP):
            arp = scapy_pkt[ARP]
            pkt = CapturedPacket(
                packet_id=pkt_counter[0],
                timestamp=ts_str,
                protocol="ARP",
                src_ip=arp.psrc,
                src_port=None,
                dst_ip=arp.pdst,
                dst_port=None,
                length=len(scapy_pkt),
                info="ARP Request" if arp.op == 1 else "ARP Reply",
            )
            analyzer.record(pkt)
            return

        if not scapy_pkt.haslayer(IP):
            return
        ip = scapy_pkt[IP]

        if scapy_pkt.haslayer(TCP):
            tcp = scapy_pkt[TCP]
            proto = "HTTP" if 80 in (tcp.sport, tcp.dport) or 8080 in (tcp.sport, tcp.dport) else (
                "TLS" if 443 in (tcp.sport, tcp.dport) else "TCP"
            )
            pkt = CapturedPacket(
                packet_id=pkt_counter[0],
                timestamp=ts_str,
                protocol=proto,
                src_ip=ip.src,
                src_port=int(tcp.sport),
                dst_ip=ip.dst,
                dst_port=int(tcp.dport),
                length=len(scapy_pkt),
                tcp_flags=str(tcp.flags),
                info=f"seq={tcp.seq} ack={tcp.ack}",
                payload_ascii=sanitize_ascii(raw_bytes),
                payload_hex=to_hex_preview(raw_bytes),
                alerts=inspect_payload_for_alerts(proto, raw_bytes, int(tcp.dport)),
            )
            analyzer.record(pkt)
        elif scapy_pkt.haslayer(UDP):
            udp = scapy_pkt[UDP]
            proto = "DNS" if scapy_pkt.haslayer(DNS) or 53 in (udp.sport, udp.dport) else "UDP"
            info = f"DNS query" if proto == "DNS" else f"UDP datagram ({len(raw_bytes)}B)"
            pkt = CapturedPacket(
                packet_id=pkt_counter[0],
                timestamp=ts_str,
                protocol=proto,
                src_ip=ip.src,
                src_port=int(udp.sport),
                dst_ip=ip.dst,
                dst_port=int(udp.dport),
                length=len(scapy_pkt),
                info=info,
                payload_ascii=sanitize_ascii(raw_bytes),
                payload_hex=to_hex_preview(raw_bytes),
                alerts=inspect_payload_for_alerts(proto, raw_bytes, int(udp.dport)),
            )
            analyzer.record(pkt)
        elif scapy_pkt.haslayer(ICMP):
            icmp = scapy_pkt[ICMP]
            pkt = CapturedPacket(
                packet_id=pkt_counter[0],
                timestamp=ts_str,
                protocol="ICMP",
                src_ip=ip.src,
                src_port=None,
                dst_ip=ip.dst,
                dst_port=None,
                length=len(scapy_pkt),
                info=f"ICMP type={icmp.type} code={icmp.code}",
                payload_ascii=sanitize_ascii(raw_bytes),
                payload_hex=to_hex_preview(raw_bytes),
            )
            analyzer.record(pkt)

    sniff(iface=interface, prn=handle, count=count if count > 0 else 0, store=False)


def sniff_live_raw_socket(analyzer: PacketAnalyzer, count: int) -> None:
    if not hasattr(socket, "AF_PACKET"):
        raise RuntimeError("Raw AF_PACKET sockets require Linux; install scapy for cross-platform live capture.")
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    pkt_id = 0
    try:
        while count == 0 or len(analyzer.packets) < count:
            frame, _ = sock.recvfrom(65535)
            pkt_id += 1
            ts_str = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
            pkt = parse_ipv4_frame(frame, pkt_id, ts_str)
            if pkt:
                analyzer.record(pkt)
    finally:
        sock.close()


def run_simulation(analyzer: PacketAnalyzer, count: int, delay: float) -> None:
    """Simulate realistic enterprise LAN traffic + security anomalies for safe offline demos."""
    templates = [
        ("ARP", "192.168.1.15", None, "192.168.1.1", None, 42, "", "Who has 192.168.1.1? Tell 192.168.1.15", b""),
        ("DNS", "192.168.1.15", 54120, "8.8.8.8", 53, 74, "", "Standard query A api.github.com", b"api.github.com"),
        ("TLS", "192.168.1.15", 51422, "140.82.114.6", 443, 517, "PSH,ACK", "TLSv1.3 Client Hello (SNI=api.github.com)", b"\x16\x03\x01\x02\x00ClientHello api.github.com"),
        ("HTTP", "192.168.1.22", 49811, "10.0.0.50", 80, 248, "PSH,ACK", "POST /login HTTP/1.1", b"POST /login HTTP/1.1\r\nHost: intranet.local\r\n\r\nuser=admin&password=SuperSecret2026"),
        ("ICMP", "192.168.1.15", None, "1.1.1.1", None, 98, "", "Echo Request (Ping) seq=1", b"abcdefghijklmnopqrstuvwabcdefghi"),
        ("HTTP", "192.168.1.44", 55301, "10.0.0.50", 8080, 196, "PSH,ACK", "GET /search?q=1' OR '1'='1 HTTP/1.1", b"GET /search?q=1' OR '1'='1 HTTP/1.1\r\nHost: portal.local"),
        ("TCP", "10.10.20.99", 41001, "192.168.1.10", 22, 60, "SYN", "SSH connection attempt", b""),
        ("TCP", "10.10.20.99", 41002, "192.168.1.10", 80, 60, "SYN", "Port probe", b""),
        ("TCP", "10.10.20.99", 41003, "192.168.1.10", 443, 60, "SYN", "Port probe", b""),
        ("TCP", "10.10.20.99", 41004, "192.168.1.10", 3306, 60, "SYN", "MySQL port probe", b""),
        ("TCP", "10.10.20.99", 41005, "192.168.1.10", 8080, 60, "SYN", "Alt-HTTP port probe", b""),
        ("DNS", "192.168.1.33", 58901, "192.168.1.1", 53, 148, "", "TXT query suspicious subdomain", b"4a6f686e446f652d657866696c74726174696f6e2d6368756e6b3031.bad-c2.example.com"),
        ("UDP", "192.168.1.15", 5353, "224.0.0.251", 5353, 112, "", "mDNS service discovery", b"_http._tcp.local"),
        ("HTTP", "192.168.1.18", 50234, "10.0.0.50", 80, 210, "PSH,ACK", "GET /admin HTTP/1.1", b"GET /admin HTTP/1.1\r\nAuthorization: Basic YWRtaW46YWRtaW4xMjM="),
        ("TCP", "192.168.1.15", 52210, "10.0.0.20", 23, 88, "PSH,ACK", "Telnet session traffic", b"login: root\r\n"),
    ]

    rng = random.Random(42)
    for i in range(1, count + 1):
        tpl = templates[(i - 1) % len(templates)] if i <= len(templates) else rng.choice(templates)
        proto, src_ip, src_port, dst_ip, dst_port, length, flags, info, payload = tpl
        ts_str = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        pkt = CapturedPacket(
            packet_id=i,
            timestamp=ts_str,
            protocol=proto,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            length=length,
            tcp_flags=flags,
            info=info,
            payload_ascii=sanitize_ascii(payload),
            payload_hex=to_hex_preview(payload),
            alerts=inspect_payload_for_alerts(proto, payload, dst_port),
        )
        analyzer.record(pkt)
        if delay > 0:
            time.sleep(delay)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CodeAlpha Task 1 — Basic Network Sniffer & Packet Analyzer"
    )
    parser.add_argument("-i", "--interface", help="Network interface for live capture (e.g., eth0, wlan0)")
    parser.add_argument("-c", "--count", type=int, default=15, help="Number of packets to capture (0 = unlimited)")
    parser.add_argument("--pcap", help="Analyze packets from an existing .pcap file")
    parser.add_argument("--simulate", action="store_true", help="Run safe offline traffic simulation for demo/testing")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay in seconds between simulated packets")
    parser.add_argument("--proto", help="Filter by protocol (TCP, UDP, ICMP, DNS, HTTP, TLS, ARP)")
    parser.add_argument("--ip", help="Filter by source or destination IP address")
    parser.add_argument("--port", type=int, help="Filter by source or destination port")
    parser.add_argument("--hex", action="store_true", help="Show hex payload preview alongside ASCII")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    parser.add_argument("--export-json", help="Export capture session to JSON file")
    parser.add_argument("--export-csv", help="Export capture session to CSV file")
    parser.add_argument("--export-md", help="Export capture session to Markdown report")
    args = parser.parse_args()

    if args.no_color or not sys.stdout.isatty():
        Colors.disable()

    print(f"{Colors.CYAN}{Colors.BOLD}CodeAlpha Cyber Security — Basic Network Sniffer v1.0{Colors.RESET}")
    analyzer = PacketAnalyzer(
        proto_filter=args.proto,
        ip_filter=args.ip,
        port_filter=args.port,
        show_hex=args.hex,
    )

    try:
        if args.simulate:
            print(f"[*] Mode: Offline Simulation ({args.count} packets)\n")
            run_simulation(analyzer, args.count, args.delay)
        elif args.pcap:
            print(f"[*] Mode: Offline PCAP Analysis ({args.pcap})\n")
            sniff_pcap(args.pcap, analyzer, args.count)
        else:
            mode = "Scapy Live Capture" if SCAPY_AVAILABLE else "Raw Socket Live Capture"
            print(f"[*] Mode: {mode} (iface={args.interface or 'default'}, count={args.count})\n")
            if SCAPY_AVAILABLE:
                sniff_live_scapy(analyzer, args.interface, args.count)
            else:
                sniff_live_raw_socket(analyzer, args.count)
    except PermissionError:
        print(
            "[!] Permission denied: Live packet capture requires Administrator/root privileges.\n"
            "    Run with sudo (Linux/macOS) or Administrator terminal (Windows), or use --simulate."
        )
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[*] Capture stopped by user.")

    analyzer.print_summary()

    if args.export_json:
        analyzer.export_json(args.export_json)
    if args.export_csv:
        analyzer.export_csv(args.export_csv)
    if args.export_md:
        analyzer.export_markdown(args.export_md)


if __name__ == "__main__":
    main()
