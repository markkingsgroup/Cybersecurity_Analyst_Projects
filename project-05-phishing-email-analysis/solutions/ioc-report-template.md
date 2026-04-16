# Phishing Email IOC Report

> **MarkKings Group LLC | By Akam Dasi**
> Project 05 — Phishing Email Analysis and IOC Extraction

---

## Report Information

| Field | Value |
|---|---|
| **Report ID** | IOC-05-[YYYYMMDD]-[###] |
| **Date** | [YYYY-MM-DD] |
| **Analyst** | Akam Dasi |
| **Organization** | MarkKings Group LLC |
| **Incident Type** | Phishing Email Analysis |
| **Email Source** | Employee-reported / [Source] |
| **Classification** | CONFIDENTIAL |

---

## 1. Executive Summary

*[2–3 sentences: What was found, how dangerous, what to do.]*

**Example:**
> Analysis of a suspicious email reported by an employee on [DATE] confirmed a credential harvesting phishing campaign targeting Microsoft 365 accounts. The email failed all authentication checks (SPF, DKIM, DMARC) and contained links to a recently-registered fraudulent domain. Immediate blocking of the identified IOCs and user awareness notification are recommended.

---

## 2. Email Authentication Analysis

| Check | Result | Detail |
|---|---|---|
| **SPF** | [ ] Pass  [ ] Fail  [ ] Softfail  [ ] None | |
| **DKIM** | [ ] Pass  [ ] Fail  [ ] None | |
| **DMARC** | [ ] Pass  [ ] Fail  [ ] None | Policy: |
| **Sender Domain Age** | [Days since registration] | WHOIS: |
| **Return-Path Matches From** | [ ] Yes  [ ] No | |
| **Reply-To Mismatches From** | [ ] Yes  [ ] No | |

**Overall Email Authentication Verdict:** `FAIL — High Confidence Phishing`

---

## 3. Email Metadata

| Header | Value | Notes |
|---|---|---|
| **From (Display)** | | Often spoofed |
| **From (Address)** | | Check domain |
| **Return-Path** | | True bounce address |
| **Reply-To** | | Different = suspicious |
| **Originating IP** | | Check AbuseIPDB |
| **X-Mailer** | | Phishing kit indicator |
| **Message-ID Domain** | | Should match From domain |
| **Subject** | | Urgency/fear tactics? |
| **Date Sent** | | Off-hours = suspicious |

---

## 4. Indicators of Compromise (IOCs)

### 4.1 IP Addresses

| # | IP Address | Country | ISP | VT Score | AbuseIPDB Score | Verdict | Action |
|---|---|---|---|---|---|---|---|
| 1 | | | | / | % | | Block |
| 2 | | | | / | % | | |

### 4.2 Domains

| # | Domain | Registrar | Registration Date | VT Score | Category | Verdict | Action |
|---|---|---|---|---|---|---|---|
| 1 | | | | / | | MALICIOUS | Block |
| 2 | | | | / | | | |

### 4.3 URLs

| # | URL | VT Score | URLScan Category | Redirects To | Verdict |
|---|---|---|---|---|---|
| 1 | | / | Phishing | | MALICIOUS |
| 2 | | / | | | |

### 4.4 Email Addresses

| # | Email Address | Domain | Role in Attack |
|---|---|---|---|
| 1 | | | Sender / Reply-To |
| 2 | | | Support contact |

### 4.5 File Hashes (Attachments)

| # | Filename | Type | SHA256 | MD5 | VT Score | Verdict |
|---|---|---|---|---|---|---|
| 1 | | PDF | | | / | |

---

## 5. Attack Technique Analysis

### Phishing Type

| Technique | Observed | Evidence |
|---|---|---|
| Credential Harvesting | [ ] Yes | Fake login page |
| Malware Delivery | [ ] Yes | Malicious attachment |
| BEC / Business Email Compromise | [ ] Yes | Wire transfer / data request |
| Spear Phishing | [ ] Yes | Targeted by name/role |
| Watering Hole | [ ] No | |
| Vishing / SMS Phishing | [ ] No | |

### Social Engineering Tactics Used

- [ ] Urgency/Fear: "Your account will be suspended"
- [ ] Authority: Impersonating IT/Microsoft/CEO
- [ ] Scarcity: "Verify within 24 hours"
- [ ] Brand Impersonation: Microsoft 365 logo/branding
- [ ] URL Obfuscation: Subdomain squatting, defanged URLs
- [ ] Subject Line Manipulation: [ACTION REQUIRED], URGENT

---

## 6. MITRE ATT&CK Mapping

| Tactic | Technique | Sub-technique | ID | Evidence |
|---|---|---|---|---|
| Initial Access | Phishing | Spearphishing Link | T1566.001 | URL in email body to credential harvester |
| Initial Access | Phishing | Spearphishing Attachment | T1566.002 | PDF attachment |
| Credential Access | Steal Web Session Cookie | — | T1539 | Target: steal session after login |
| Credential Access | Input Capture | Web Portal Capture | T1056.003 | Fake Microsoft login form |
| Defense Evasion | Masquerading | — | T1036 | Microsoft branding, legitimate-looking sender |
| Collection | Email Collection | — | T1114 | If credential harvested, email access achieved |

---

## 7. Threat Intelligence Summary

| Source | Finding |
|---|---|
| **VirusTotal** | Domain `securelogin-update.xyz`: [X]/[Y] engines flagged as phishing |
| **AbuseIPDB** | IP `185.234.219.45`: [X]% confidence, [N] reports, country: [CC] |
| **URLScan.io** | URL screenshot shows fake Microsoft 365 login page |
| **WHOIS** | Domain registered [N] days ago via [Registrar], privacy-protected |
| **MXToolbox** | SPF softfail, no valid DMARC record |

---

## 8. Recommended Controls

### Immediate Actions (Within 24 Hours)

| # | Action | Owner | Priority |
|---|---|---|---|
| 1 | Block all identified IPs and domains at email gateway and firewall | Security Team | IMMEDIATE |
| 2 | Send user awareness notification to all employees | Security/HR | IMMEDIATE |
| 3 | Search email gateway logs for this email received by other users | Security Team | IMMEDIATE |
| 4 | Revoke sessions for any users who may have clicked the link | IT/Security | IMMEDIATE |
| 5 | Force MFA re-enrollment for affected accounts | IT | IMMEDIATE |

### Short-Term Recommendations (30 Days)

| # | Action | Owner |
|---|---|---|
| 1 | Enforce DMARC with `p=reject` policy on company domain | IT/Email Admin |
| 2 | Implement email banner warning on external emails | IT/Email Admin |
| 3 | Enable Microsoft Defender Safe Links / Safe Attachments | IT |
| 4 | Conduct phishing simulation training | Security/HR |
| 5 | Block attachment types: .xlsm, .docm, .js, .vbs, .hta | IT/Email Admin |

---

## 9. Blocklist for Email Gateway / Firewall

```
# MarkKings Group LLC — Phishing IOC Blocklist
# Date: [YYYY-MM-DD]
# Analyst: Akam Dasi
# Incident: IOC-05-[YYYYMMDD]-[###]

# IPs to block
[IP1]
[IP2]

# Domains to block (add to DNS blackhole / email gateway)
securelogin-update.xyz
m365-helpdesk.info

# URLs to block at web proxy/firewall
http://securelogin-update.xyz/m365/verify
```

---

## 10. Sign-Off

| Role | Name | Date | Signature |
|---|---|---|---|
| Analyst | Akam Dasi | | |
| SOC Lead | | | |
| CISO | | | |

---

*MarkKings Group LLC | By Akam Dasi | Project 05 — Phishing IOC Report Template*
