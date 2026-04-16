# Traffic Analysis Incident Report

> **MarkKings Group LLC | By Akam Dasi**
> **Template Version:** 1.0 | **Classification:** INTERNAL USE ONLY

---

## Report Header

| Field | Value |
|---|---|
| **Report ID** | IR-01-[YYYYMMDD]-[###] |
| **Report Date** | [Date] |
| **Analyst Name** | Akam Dasi |
| **Organization** | MarkKings Group LLC |
| **Report Type** | Network Traffic Analysis |
| **Classification** | Internal — Confidential |
| **Status** | [ ] Draft  [ ] Final |

---

## 1. Executive Summary

*[2–3 sentences. What was captured, when, on what system/interface. Were any threats or anomalies identified? What is the overall risk level?]*

**Example:**
> On [DATE] at [TIME], a 15-minute packet capture was performed on interface eth0 of the analyst workstation during normal lab operations. The capture revealed HTTP traffic containing plaintext authentication credentials transmitted to an external server. The risk is rated HIGH due to the unencrypted transmission of sensitive credentials.

---

## 2. Capture Details

| Parameter | Value |
|---|---|
| **Capture Start Time** | [HH:MM:SS] |
| **Capture End Time** | [HH:MM:SS] |
| **Duration** | [X minutes] |
| **Network Interface** | [eth0 / wlan0 / ens33] |
| **Capture Filter Applied** | [none / "port 80" / etc.] |
| **Total Packets Captured** | [####] |
| **Total Capture File Size** | [X MB] |
| **PCAP File Name** | lab01-capture-[YYYYMMDD].pcap |
| **Analyst Workstation OS** | Kali Linux 2024.x |

---

## 3. Protocol Distribution

| Protocol | Packet Count | % of Total | Notes |
|---|---|---|---|
| TCP | | | |
| UDP | | | |
| HTTP | | | Unencrypted web traffic |
| HTTPS / TLS | | | Encrypted web traffic |
| DNS | | | Name resolution queries |
| ICMP | | | Ping/traceroute |
| ARP | | | Layer 2 address resolution |
| Other | | | |
| **TOTAL** | | **100%** | |

---

## 4. External IP Addresses Observed

*List all unique IP addresses that are NOT in RFC 1918 private ranges (10.x.x.x, 172.16–31.x.x, 192.168.x.x).*

| # | External IP Address | Hostname (if resolved) | Protocol(s) | Traffic Volume | Geolocation | Risk Level |
|---|---|---|---|---|---|---|
| 1 | | | | | | |
| 2 | | | | | | |
| 3 | | | | | | |
| 4 | | | | | | |
| 5 | | | | | | |

**How to gather this data in Wireshark:**
- Statistics > Endpoints > IPv4 tab — shows all unique IPs and byte counts
- Statistics > Conversations > IPv4 tab — shows communication pairs

---

## 5. DNS Queries Observed

| # | Query Type | Domain / Hostname Queried | Resolved IP | Timestamp |
|---|---|---|---|---|
| 1 | A | | | |
| 2 | A | | | |
| 3 | AAAA | | | |
| 4 | MX | | | |

---

## 6. HTTP Traffic Analysis

### 6.1 HTTP Requests Summary

| # | Method | URL | Response Code | Content-Type | Size |
|---|---|---|---|---|---|
| 1 | GET | | | | |
| 2 | POST | | | | |

### 6.2 HTTP Objects Exported

| File Name | File Type | Size | Source URL | Notes |
|---|---|---|---|---|
| | | | | |

### 6.3 Credentials / Sensitive Data in Plaintext Traffic

> ⚠️ This section documents security findings. Handle with care.

| # | Protocol | Source IP | Destination IP | Destination Port | Data Found | Packet Number |
|---|---|---|---|---|---|---|
| 1 | HTTP POST | | | 80 | Username: _______ Password: _______ | #_____ |

**Wireshark filter used:** `http.request.method == "POST"`

---

## 7. Anomalous or Suspicious Traffic

*Document any traffic that appears unusual, unexpected, or potentially malicious.*

| # | Observation | Protocol | Source | Destination | Why Suspicious | Packet Numbers |
|---|---|---|---|---|---|---|
| 1 | | | | | | |
| 2 | | | | | | |

---

## 8. Findings Summary

| # | Finding | Severity | Impact |
|---|---|---|---|
| 1 | Plaintext credential transmission over HTTP | **HIGH** | Credentials exposed to network interception |
| 2 | [Add additional finding] | | |
| 3 | [Add additional finding] | | |

**Severity Ratings:**
- **CRITICAL** — Immediate exploitation possible, data breach likely
- **HIGH** — Significant risk, exploitation likely with minimal effort
- **MEDIUM** — Moderate risk, requires some skill or access to exploit
- **LOW** — Limited risk, minor information disclosure

---

## 9. Risk Assessment

| Metric | Assessment |
|---|---|
| **Overall Risk Rating** | [ ] Critical  [ ] High  [ ] Medium  [ ] Low |
| **Likelihood of Exploitation** | [ ] High  [ ] Medium  [ ] Low |
| **Potential Impact** | [ ] High  [ ] Medium  [ ] Low |
| **Affected Systems** | [List hostnames or IPs] |
| **Data at Risk** | [Describe: credentials, PII, internal data, etc.] |

---

## 10. Recommendations and Remediation

| Priority | Recommendation | Responsible Team | Target Date |
|---|---|---|---|
| 1 | Enforce HTTPS for all internal web applications | Web/Dev Team | Immediate |
| 2 | Deploy HTTP Strict Transport Security (HSTS) | Web/Dev Team | 30 days |
| 3 | Block HTTP (port 80) outbound at the firewall | Network Team | 30 days |
| 4 | Deploy a web proxy with TLS inspection | Security Team | 60 days |
| 5 | Educate users on risks of unencrypted protocols | HR/Security | 30 days |

---

## 11. Appendices

### Appendix A — PCAP File Hash

```
SHA256: [Run: sha256sum lab01-capture.pcap]
```

### Appendix B — Wireshark Filters Used

```
http
dns
tls
icmp
http.request.method == "POST"
frame contains "password"
```

### Appendix C — Screenshot References

- Screenshot 1: Wireshark main capture window
- Screenshot 2: HTTP POST filter applied
- Screenshot 3: Follow TCP Stream showing plaintext credentials
- Screenshot 4: Statistics > Endpoints > IPv4

---

## Report Sign-Off

| Role | Name | Signature | Date |
|---|---|---|---|
| Analyst | Akam Dasi | | |
| Reviewer | | | |

---

*MarkKings Group LLC | By Akam Dasi | Project 01 — Traffic Analysis Incident Report Template*
