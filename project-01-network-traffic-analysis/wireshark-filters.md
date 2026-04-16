# Wireshark Display Filter Reference Card

> **MarkKings Group LLC | By Akam Dasi**
> Project 01 — Network Traffic Capture and Protocol Analysis

---

## How to Use

1. In Wireshark, click the **filter bar** at the top of the packet list
2. Type a filter expression (case-sensitive for protocol names)
3. Press **Enter** or click the blue arrow to apply
4. Green bar = valid filter | Red bar = syntax error | Yellow bar = warning

---

## Protocol Filters

| Filter | Description |
|--------|-------------|
| `http` | All HTTP traffic (port 80) |
| `https` | Display filter for HTTPS (use `tls` instead) |
| `tls` | All TLS/SSL encrypted traffic |
| `dns` | All DNS queries and responses |
| `icmp` | All ICMP traffic (ping, traceroute) |
| `icmpv6` | ICMPv6 traffic |
| `tcp` | All TCP traffic |
| `udp` | All UDP traffic |
| `arp` | ARP broadcasts and replies |
| `ftp` | FTP control channel |
| `ftp-data` | FTP data transfer |
| `ssh` | SSH traffic (port 22) |
| `smtp` | SMTP email traffic |
| `pop` | POP3 email retrieval |
| `imap` | IMAP email traffic |
| `dhcp` or `bootp` | DHCP address assignment |
| `nbns` | NetBIOS Name Service |
| `smb` | Server Message Block (Windows file shares) |

---

## HTTP Filters

| Filter | Description |
|--------|-------------|
| `http.request` | All HTTP requests |
| `http.response` | All HTTP responses |
| `http.request.method == "GET"` | HTTP GET requests only |
| `http.request.method == "POST"` | HTTP POST requests (may contain credentials) |
| `http.request.method == "PUT"` | HTTP PUT requests |
| `http.response.code == 200` | HTTP 200 OK responses |
| `http.response.code == 404` | HTTP 404 Not Found responses |
| `http.response.code == 301` | HTTP 301 redirects |
| `http.request.uri contains "login"` | Requests to URLs containing "login" |
| `http.request.uri contains "admin"` | Requests to admin URLs |
| `http.host == "example.com"` | HTTP traffic to a specific host |
| `http contains "password"` | Any HTTP packet containing the word "password" |
| `http contains "username"` | Any HTTP packet containing "username" |

---

## IP Address Filters

| Filter | Description |
|--------|-------------|
| `ip.addr == 192.168.1.1` | All traffic to/from a specific IP |
| `ip.src == 192.168.1.1` | Traffic originating from a specific IP |
| `ip.dst == 192.168.1.1` | Traffic destined to a specific IP |
| `ip.addr == 192.168.1.0/24` | All traffic on a /24 subnet |
| `!(ip.addr == 192.168.1.1)` | Exclude a specific IP |
| `ip.src == 10.0.0.0/8` | Traffic from RFC1918 private range |
| `!(ip.addr == 10.0.0.0/8)` | Show only external (non-RFC1918) traffic |

---

## Port and Service Filters

| Filter | Description |
|--------|-------------|
| `tcp.port == 80` | Traffic on port 80 (HTTP) |
| `tcp.port == 443` | Traffic on port 443 (HTTPS) |
| `tcp.port == 22` | SSH traffic |
| `tcp.port == 21` | FTP control |
| `tcp.port == 25` | SMTP email |
| `tcp.port == 3389` | RDP traffic |
| `tcp.port == 445` | SMB file sharing |
| `udp.port == 53` | DNS (UDP) |
| `tcp.dstport == 80` | Outbound HTTP connections |
| `tcp.srcport == 80` | Inbound HTTP responses |

---

## DNS Filters

| Filter | Description |
|--------|-------------|
| `dns` | All DNS traffic |
| `dns.qry.name == "example.com"` | DNS lookup for specific domain |
| `dns.qry.name contains "google"` | DNS lookups containing "google" |
| `dns.qry.type == 1` | DNS A record queries |
| `dns.qry.type == 28` | DNS AAAA (IPv6) queries |
| `dns.qry.type == 15` | DNS MX record queries |
| `dns.flags.response == 1` | DNS responses only |
| `dns.flags.response == 0` | DNS queries only |

---

## TCP Analysis Filters

| Filter | Description |
|--------|-------------|
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | TCP SYN packets (connection starts) |
| `tcp.flags.fin == 1` | TCP FIN packets (connection teardown) |
| `tcp.flags.reset == 1` | TCP RST packets (connection resets, possible port scan) |
| `tcp.analysis.retransmission` | Retransmitted packets (network issues) |
| `tcp.analysis.duplicate_ack` | Duplicate ACKs (packet loss indicator) |

---

## Security / Attack Detection Filters

| Filter | Description |
|--------|-------------|
| `frame contains "password"` | Any frame with "password" string |
| `frame contains "passwd"` | Any frame with "passwd" string |
| `frame contains "Authorization"` | HTTP Basic Auth headers |
| `http.authbasic` | HTTP Basic Authentication |
| `icmp and icmp.type == 8` | ICMP Echo Requests (ping sweep) |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | SYN scan (Nmap default) |
| `tcp.flags.reset == 1 && tcp.flags.ack == 0` | RST scan |
| `tcp.window_size == 1024` | Nmap OS fingerprinting signature |
| `dns.qry.name contains ".onion"` | Tor hidden service lookups |
| `http.request.uri contains "/../"` | Directory traversal attempts |
| `http.request.uri contains "SELECT"` | SQL injection in URL |
| `http.request.uri contains "script"` | XSS attempt in URL |

---

## Combining Filters (Boolean Operators)

| Operator | Symbol | Example |
|---|---|---|
| AND | `&&` or `and` | `http && ip.src == 192.168.1.5` |
| OR | `\|\|` or `or` | `http \|\| dns` |
| NOT | `!` or `not` | `!arp && !dns` |
| Grouping | `( )` | `(http or dns) and ip.dst == 10.0.0.1` |

---

## Follow TCP/HTTP Streams

To see the full conversation between client and server:
1. Right-click any packet
2. Select **Follow > TCP Stream** or **Follow > HTTP Stream**
3. A window shows the complete request and response in readable text

This is the most effective way to find credentials and sensitive data.

---

## Useful Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+E` | Stop/Start capture |
| `Ctrl+K` | Capture Options |
| `Ctrl+S` | Save capture |
| `Ctrl+F` | Find packet (string search) |
| `Ctrl+G` | Go to specific packet number |
| `Ctrl+M` | Mark packet |
| `Ctrl+Shift+N` | Jump to next marked packet |
| `Ctrl+R` | Restart capture |

---

*MarkKings Group LLC | By Akam Dasi | Project 01 — Wireshark Filter Reference*
