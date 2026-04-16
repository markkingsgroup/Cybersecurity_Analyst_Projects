# Incident Response Report — NIST SP 800-61

> **MarkKings Group LLC | By Akam Dasi**
> Based on NIST SP 800-61 Rev. 2 — Computer Security Incident Handling Guide

---

## Report Header

| Field | Value |
|---|---|
| **Report Title** | Security Incident Report |
| **Incident ID** | IR-07-[YYYYMMDD]-[###] |
| **Report Date** | [YYYY-MM-DD] |
| **Incident Analyst** | Akam Dasi |
| **Organization** | MarkKings Group LLC |
| **Report Status** | [ ] Preliminary  [ ] Final |
| **Incident Status** | [ ] Active  [ ] Contained  [ ] Closed |
| **Classification** | CONFIDENTIAL |

---

## 1. Executive Summary

*[3–5 sentences: What was detected, when, on what system, what happened, and what was done.]*

**Example:**
> On [DATE] at approximately 03:00 AM, MarkKings Group LLC SIEM detected unusual outbound traffic from workstation [HOSTNAME] to an Eastern European IP address on TCP port 4444. Investigation confirmed a true positive: the workstation was compromised via [attack vector]. The attacker established persistence via a malicious scheduled task and registry key. The system was isolated, artifacts were collected, and persistence mechanisms were removed. Recovery was completed by restoring from a clean snapshot.

---

## 2. Incident Classification

| Field | Value |
|---|---|
| **NIST Incident Category** | CAT 1 — Unauthorized Access |
| **Severity** | [ ] Critical  [ ] High  [ ] Medium  [ ] Low |
| **Attack Type** | [ ] Malware  [ ] Intrusion  [ ] Phishing  [ ] Insider  [ ] Other |
| **Attack Stage** | [ ] Reconnaissance  [ ] Initial Access  [ ] Execution  [ ] Persistence  [ ] Exfiltration |
| **Data Affected** | [ ] PII  [ ] Credentials  [ ] IP  [ ] Financial  [ ] No sensitive data |

---

## 3. Detection

### 3.1 Initial Detection

| Field | Value |
|---|---|
| **Detection Method** | SIEM Alert / IDS / User Report / Other |
| **Alert Name** | [SIEM alert rule name] |
| **Alert Triggered** | [YYYY-MM-DD HH:MM:SS TZ] |
| **Assigned To** | Akam Dasi |
| **Detection-to-Triage Time** | [X] minutes |

### 3.2 Indicators That Triggered Alert

| Indicator | Value | Why Suspicious |
|---|---|---|
| Destination IP | [IP] | Eastern European IP, no business relationship |
| Destination Port | [Port] | Non-standard port (not 80/443/25/53) |
| Process Name | [Name] | Unusual process for that workstation |
| Traffic Volume | [Volume] | Abnormal for time of day |

---

## 4. NIST SP 800-61 Phase Tracking

### Phase 1 — Preparation

| Control | Status | Notes |
|---|---|---|
| SIEM/IDS deployed | [x] Complete | Splunk with detection rules |
| Sysmon installed on endpoints | [x] Complete | SwiftOnSecurity config |
| Incident response plan exists | [x] Complete | This document |
| IR team contact list available | [ ] | |
| Forensic collection scripts ready | [x] Complete | triage.ps1 |
| Evidence storage prepared | [x] Complete | ir-triage-[TIMESTAMP]/ folder |

---

### Phase 2 — Detection and Analysis

**Triage Questions Answered:**

| Question | Answer |
|---|---|
| Is this a true positive? | [ ] Yes  [ ] No |
| Is the incident still active? | [ ] Yes  [ ] No |
| What systems are affected? | [List hostnames/IPs] |
| Has data been exfiltrated? | [ ] Yes  [ ] No  [ ] Unknown |
| Is there ongoing attacker access? | [ ] Yes  [ ] No |

**Timeline of Events (Summary):**

| Time | Event | Source |
|---|---|---|
| [HH:MM] | Attacker activity begins | Sysmon Event ID 1 |
| [HH:MM] | SIEM alert triggered | Splunk |
| [HH:MM] | Analyst triage begins | Analyst log |
| [HH:MM] | True positive confirmed | triage.ps1 output |
| [HH:MM] | System isolated | Network change |

**Key Evidence Found:**

| Evidence Item | Source | Description |
|---|---|---|
| Malicious scheduled task | Event ID 4698 | Task "WindowsUpdateHelper" — runs powershell hidden |
| Registry Run key | HKLM\..\Run | "SecurityUpdate" → C:\Windows\Temp\update.exe |
| Suspicious process | Process list | update.exe from C:\Windows\Temp |
| External C2 connection | netstat | 185.234.219.45:4444 |

---

### Phase 3 — Containment, Eradication, and Recovery

#### 3.1 Containment

| Action | Performed By | Timestamp | Notes |
|---|---|---|---|
| System isolated from network | Akam Dasi | [HH:MM] | VirtualBox network adapter set to Host-Only |
| C2 IP blocked at firewall | Akam Dasi | [HH:MM] | New-NetFirewallRule -RemoteAddress [IP] |
| User account password reset | | | |
| Active sessions terminated | | | |

**Containment Type:** [ ] Short-Term (immediate isolation) [ ] Long-Term (while investigation ongoing)

**Impact of Containment on Business Operations:**
> *[Describe: Did isolation affect business operations? Any services impacted?]*

#### 3.2 Eradication

| Artifact Removed | Method | Timestamp | Verified |
|---|---|---|---|
| Scheduled task "WindowsUpdateHelper" | `Unregister-ScheduledTask` | | [ ] |
| Registry key "SecurityUpdate" | `Remove-ItemProperty` | | [ ] |
| File C:\Windows\Temp\update.exe | `Remove-Item` | | [ ] |
| Any additional malware | | | [ ] |

**Root Cause Identified:** [Describe how attacker initially accessed the system]

#### 3.3 Recovery

| Action | Timestamp | Status |
|---|---|---|
| System restored from clean snapshot | | [ ] Complete |
| Windows Defender re-enabled | | [ ] Complete |
| Network connectivity restored | | [ ] Complete |
| System functionality verified | | [ ] Complete |
| Monitoring confirmed active | | [ ] Complete |

**Recovery Time Objective (RTO) met:** [ ] Yes  [ ] No — Actual recovery time: [X hours]

---

### Phase 4 — Post-Incident Activity

#### 4.1 Lessons Learned

| Question | Finding |
|---|---|
| How did the attacker get in? | |
| How long were they undetected (dwell time)? | |
| What data could have been accessed? | |
| What detection gap allowed this? | |
| What would have prevented this? | |

#### 4.2 Recommendations

| # | Recommendation | Priority | Owner | Target Date |
|---|---|---|---|---|
| 1 | | HIGH | | |
| 2 | | HIGH | | |
| 3 | | MEDIUM | | |
| 4 | | MEDIUM | | |
| 5 | | LOW | | |

---

## 5. Forensic Evidence Summary

| # | Evidence Item | Hash (SHA256) | Location | Chain of Custody |
|---|---|---|---|---|
| 1 | Triage report | | ir-triage-[TS]/triage-report-[TS].txt | Akam Dasi |
| 2 | Process list CSV | | ir-triage-[TS]/csv/processes.csv | Akam Dasi |
| 3 | Network connections CSV | | ir-triage-[TS]/csv/network-connections.csv | Akam Dasi |
| 4 | Event log exports | | event-log-export-[TS]/*.csv | Akam Dasi |
| 5 | Screenshots | | [folder] | Akam Dasi |

---

## 6. Metrics

| Metric | Value |
|---|---|
| **Time to Detect** | Alert at [TIME]; Activity began at [TIME]; Delta = [X] hours |
| **Time to Triage** | Alert triggered [TIME]; Triage complete [TIME]; Delta = [X] min |
| **Time to Contain** | Triage complete [TIME]; Isolated at [TIME]; Delta = [X] min |
| **Time to Eradicate** | [TIME] |
| **Time to Recover** | [TIME] |
| **Total Incident Duration** | [X] hours |
| **Attacker Dwell Time** | [X] hours (First activity to containment) |

---

## 7. Sign-Off

| Role | Name | Signature | Date |
|---|---|---|---|
| Incident Analyst | Akam Dasi | | |
| SOC Manager | | | |
| CISO | | | |

---

*MarkKings Group LLC | By Akam Dasi | Project 07 — NIST IR Report Template*
