# Network Sniffer Capture Report

- **Generated:** 2026-11-27 06:21:46
- **Total Packets:** 15
- **Total Bytes:** 2,033
- **Protocols:** TCP: 6, HTTP: 3, DNS: 2, ARP: 1, TLS: 1, ICMP: 1, UDP: 1

## Captured Packets

| # | Time | Protocol | Source | Destination | Length | Flags | Info | Alerts |
|---:|---|---|---|---|---:|---|---|---|
| 1 | 06:21:46.809 | ARP | `192.168.1.15` | `192.168.1.1` | 42 | - | Who has 192.168.1.1? Tell 192.168.1.15 | - |
| 2 | 06:21:46.809 | DNS | `192.168.1.15:54120` | `8.8.8.8:53` | 74 | - | Standard query A api.github.com | - |
| 3 | 06:21:46.809 | TLS | `192.168.1.15:51422` | `140.82.114.6:443` | 517 | PSH,ACK | TLSv1.3 Client Hello (SNI=api.github.com) | - |
| 4 | 06:21:46.809 | HTTP | `192.168.1.22:49811` | `10.0.0.50:80` | 248 | PSH,ACK | POST /login HTTP/1.1 | CLEARTEXT_CREDENTIAL |
| 5 | 06:21:46.809 | ICMP | `192.168.1.15` | `1.1.1.1` | 98 | - | Echo Request (Ping) seq=1 | - |
| 6 | 06:21:46.809 | HTTP | `192.168.1.44:55301` | `10.0.0.50:8080` | 196 | PSH,ACK | GET /search?q=1' OR '1'='1 HTTP/1.1 | - |
| 7 | 06:21:46.809 | TCP | `10.10.20.99:41001` | `192.168.1.10:22` | 60 | SYN | SSH connection attempt | - |
| 8 | 06:21:46.809 | TCP | `10.10.20.99:41002` | `192.168.1.10:80` | 60 | SYN | Port probe | - |
| 9 | 06:21:46.809 | TCP | `10.10.20.99:41003` | `192.168.1.10:443` | 60 | SYN | Port probe | - |
| 10 | 06:21:46.809 | TCP | `10.10.20.99:41004` | `192.168.1.10:3306` | 60 | SYN | MySQL port probe | - |
| 11 | 06:21:46.809 | TCP | `10.10.20.99:41005` | `192.168.1.10:8080` | 60 | SYN | Alt-HTTP port probe | HIGH_SYN_RATE_POSSIBLE_SCAN |
| 12 | 06:21:46.809 | DNS | `192.168.1.33:58901` | `192.168.1.1:53` | 148 | - | TXT query suspicious subdomain | LONG_DNS_QUERY_POSSIBLE_TUNNEL |
| 13 | 06:21:46.809 | UDP | `192.168.1.15:5353` | `224.0.0.251:5353` | 112 | - | mDNS service discovery | - |
| 14 | 06:21:46.809 | HTTP | `192.168.1.18:50234` | `10.0.0.50:80` | 210 | PSH,ACK | GET /admin HTTP/1.1 | HTTP_BASIC_AUTH |
| 15 | 06:21:46.809 | TCP | `192.168.1.15:52210` | `10.0.0.20:23` | 88 | PSH,ACK | Telnet session traffic | INSECURE_CLEARTEXT_PROTOCOL |
