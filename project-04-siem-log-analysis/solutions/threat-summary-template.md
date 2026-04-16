# Threat Analysis Summary Report

> **MarkKings Group LLC | By Akam Dasi**
> Project 04 — SIEM Log Analysis and Alert Tuning

---

## Report Information

| Field | Value |
|---|---|
| **Report Date** | [YYYY-MM-DD] |
| **Analysis Period** | [Start Date] to [End Date] |
| **Dataset** | BOTS v1 (Boss of the SOC) |
| **Analyst** | Akam Dasi |
| **Organization** | MarkKings Group LLC |
| **Splunk Index** | botsv1 |

---

## Executive Summary

*[3–4 sentences: What threats were identified? Who was the primary attacker? What was targeted? What is the recommended action?]*

---

## Alert Volume Analysis

| Metric | Count |
|---|---|
| Total Events Ingested | |
| Total Suricata Alerts | |
| Total Failed Logins | |
| Unique Attacking IPs | |
| Web Attack Events | |
| Port Scan Events | |
| True Positives Confirmed | |
| False Positives Identified | |

---

## Top Threats Identified

### Threat 1: SSH/Windows Brute Force Attack

| Field | Detail |
|---|---|
| **Threat Type** | Credential Brute Force |
| **MITRE ATT&CK** | T1110 — Brute Force |
| **Source IP** | [IP Address] |
| **Target System** | [Hostname/IP] |
| **Attempt Count** | [#] attempts in [X] minutes |
| **Success** | [ ] Yes  [x] No |
| **Severity** | HIGH |
| **First Seen** | [Timestamp] |
| **Last Seen** | [Timestamp] |

**SPL Query Used:**
```spl
index=botsv1 sourcetype="linux_secure" "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count by src_ip, user
| where count > 10
| sort -count
```

**Key Finding:**
> [Describe: How many attempts? Which usernames targeted? Any successful logins?]

**Recommended Action:**
- Block source IP at perimeter firewall
- Enable account lockout after 5 failures
- Implement MFA for SSH access
- Review `/var/log/auth.log` for successful logins from this IP

---

### Threat 2: Port Scanning / Reconnaissance

| Field | Detail |
|---|---|
| **Threat Type** | Network Reconnaissance — Port Scan |
| **MITRE ATT&CK** | T1046 — Network Service Discovery |
| **Source IP** | [IP Address] |
| **Target Network** | [CIDR or IP range] |
| **Ports Scanned** | [Top ports or range] |
| **Scan Type** | [ ] SYN Scan  [ ] Full Connect  [ ] UDP |
| **Severity** | HIGH |

**SPL Query Used:**
```spl
index=botsv1 sourcetype="stream:tcp"
| stats dc(dest_port) as unique_ports count by src_ip, dest_ip
| where unique_ports >= 20
| sort -unique_ports
```

**Key Finding:**
> [Describe: How many unique ports? What services were targeted? Any successful connections?]

**Recommended Action:**
- Block scanning IP at perimeter
- Review firewall rules — restrict exposed services
- Enable IDS/IPS rules for scan detection

---

### Threat 3: Web Application Attack

| Field | Detail |
|---|---|
| **Threat Type** | Web Application Attack — SQL Injection |
| **MITRE ATT&CK** | T1190 — Exploit Public-Facing Application |
| **Source IP** | [IP Address] |
| **Target URL** | [URL] |
| **Attack Parameter** | [Parameter name] |
| **Attack Volume** | [#] requests |
| **Severity** | HIGH |

**SPL Query Used:**
```spl
index=botsv1 sourcetype="stream:http"
| where match(uri_query, "(?i)(UNION|SELECT|OR 1=1|'+--)")
| stats count by src_ip, uri_path, uri_query
| sort -count
```

**Key Finding:**
> [Describe: What SQL payloads were used? Was any data extracted? What was the response code?]

**Recommended Action:**
- Review application code for parameterized query usage
- Enable WAF rules for SQLi patterns
- Block offending IP at WAF/firewall

---

## Alert Tuning Recommendations

### False Positives to Suppress

| Alert Rule | False Positive Pattern | Suppression Recommendation |
|---|---|---|
| Failed Login | Service accounts (SYSTEM, LOCAL SERVICE) performing expected auth | Whitelist specific accounts: `NOT username IN ("SYSTEM","LOCAL SERVICE")` |
| 404 Errors | Monitoring tools, health-check endpoints | Whitelist known scanning tool user-agents |
| DNS Alerts | Internal DNS server queries | Exclude internal DNS server IPs from alerts |
| Port Scan | Vulnerability scanner IP | Whitelist authorized scanner IPs |

### New Detection Rules Recommended

| Rule Name | SPL Logic | Threshold | Priority |
|---|---|---|---|
| SSH Brute Force | Failed password > 10 from same IP / 5 min | 10 attempts in 5 min | P1 |
| Web SQLi | SQLi keywords in URI | Any occurrence | P1 |
| New Admin Account | EventCode=4720 + 4732 | Any occurrence | P1 |
| Lateral Movement | 4624 (Logon Type 3) from unusual src | Any after hours | P2 |
| Persistence via Sched Task | EventCode=4698 | Any occurrence | P2 |

---

## IOC Summary (Indicators of Compromise)

| IOC Type | Value | Category | Confidence | Action |
|---|---|---|---|---|
| IP Address | [IP] | Attacker | HIGH | Block |
| IP Address | [IP] | Scanner | HIGH | Block |
| IP Address | [IP] | Web Attacker | HIGH | Block |
| Domain | [domain] | C2 / Phishing | MEDIUM | Block |
| URL Pattern | `*UNION+SELECT*` | SQLi Indicator | HIGH | Alert |

---

## MITRE ATT&CK Coverage

| Tactic | Technique | ID | Detected | Detection Method |
|---|---|---|---|---|
| Reconnaissance | Network Service Discovery | T1046 | Yes | Suricata + tcp stream |
| Credential Access | Brute Force | T1110 | Yes | Failed login SPL query |
| Initial Access | Exploit Public-Facing App | T1190 | Yes | HTTP stream SQLi filter |
| Persistence | Scheduled Task | T1053 | — | Windows Event 4698 |
| Privilege Escalation | Valid Accounts | T1078 | Yes | Windows Event 4672 |

---

## Recommendations

| Priority | Recommendation | Effort | Owner |
|---|---|---|---|
| 1 | Block top attacking IPs at perimeter firewall | Low | Network Team |
| 2 | Enable account lockout for SSH and Windows auth | Low | IT/Security |
| 3 | Tune 3 high-FP alert rules | Medium | SOC |
| 4 | Deploy WAF with SQLi ruleset in front of web app | Medium | Network/Web Team |
| 5 | Enable Splunk Real-Time Alerts for all P1 rules | Low | SOC |

---

## Analyst Sign-Off

| Field | Value |
|---|---|
| **Analyst** | Akam Dasi |
| **Organization** | MarkKings Group LLC |
| **Date** | [YYYY-MM-DD] |
| **Reviewed By** | |

---

*MarkKings Group LLC | By Akam Dasi | Project 04 — Threat Summary Report Template*
