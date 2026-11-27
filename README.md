# CodeAlpha_BasicNetworkSniffer

**CodeAlpha Cyber Security Internship — Task 1: Basic Network Sniffer**  
**Intern:** Narendra Vijay Borhade (`CA/DF1/437829`)

## Overview

`network_sniffer.py` is a Python 3 packet capture and protocol analysis tool built for Task 1 of the CodeAlpha Cyber Security Internship. It captures live network traffic via **Scapy** (with automatic fallback to Linux raw `socket` capture), parses offline `.pcap` files using pure Python, and includes an offline `--simulate` mode for safe testing and video demonstrations.

## Key Features

- **Live & Offline Capture:** Supports live interface sniffing (`scapy` / `AF_PACKET` raw sockets), offline `.pcap` analysis, and safe `--simulate` traffic replay.
- **Protocol Decoding:** Extracts Ethernet, ARP, IPv4, TCP (including flags: `SYN`, `ACK`, `PSH`, `RST`, `FIN`, `URG`), UDP, ICMP, DNS, HTTP, and TLS metadata.
- **Payload Inspection:** Displays sanitized ASCII and optional Hex (`--hex`) payload previews.
- **Security Anomaly Detection:** Flags cleartext HTTP credentials, `Authorization: Basic` headers, SQLi/XSS payloads, telnet/FTP cleartext sessions, suspicious long DNS queries, and high-rate TCP SYN scan bursts.
- **Filtering & Reporting:** Filter by `--proto`, `--ip`, or `--port`, and export structured reports via `--export-json`, `--export-csv`, and `--export-md`.

## Quick Start

```bash
# 1. Install optional Scapy dependency for live capture
pip install -r requirements.txt

# 2. Safe offline simulation (no root/admin required)
python3 network_sniffer.py --simulate --count 15 --hex --export-md capture_report.md --export-json capture.json

# 3. Filter simulated traffic to HTTP only
python3 network_sniffer.py --simulate --proto HTTP

# 4. Live packet capture (requires root/Administrator)
sudo python3 network_sniffer.py -i eth0 -c 50 --export-csv live_capture.csv

# 5. Analyze an existing PCAP file
python3 network_sniffer.py --pcap sample.pcap --hex
```

## Legal & Ethical Notice

Use this tool only on networks you own or have explicit written authorization to monitor.
