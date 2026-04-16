# Project 05 — Phishing Email Analysis and IOC Extraction

> **MarkKings Group LLC | By Akam Dasi**
> **Difficulty:** ★★ Intermediate | **Estimated Time:** 3–5 Hours

---

## Scenario

An employee at MarkKings Group LLC forwarded a suspicious email claiming to be from the company's IT department, requesting credentials for a "security audit." Your job as a Tier 2 SOC Analyst is to analyze the email headers, extract all Indicators of Compromise (IOCs), check them against threat intelligence platforms, map the attack to MITRE ATT&CK, and produce an IOC report with recommended controls.

---

## Learning Objectives

By completing this project you will be able to:
- Read and decode raw email headers (Received chain, SPF, DKIM, DMARC)
- Identify the true originating IP address of a phishing email
- Extract URLs, domains, IP addresses, and attachment hashes from email files
- Use VirusTotal, AbuseIPDB, and URLScan.io for IOC enrichment
- Map phishing techniques to MITRE ATT&CK
- Write an IOC report with recommendations

---

## Prerequisites

| Requirement | Details |
|---|---|
| OS | Any (Windows, Linux, macOS) or Kali Linux VM |
| Python | Python 3.8+ with pip |
| Accounts | VirusTotal API (free tier) — https://virustotal.com |
| Accounts | AbuseIPDB API (free tier) — https://abuseipdb.com |
| Accounts | URLScan.io (free tier) — https://urlscan.io |
| Tools | MXToolbox (web-based) — https://mxtoolbox.com |

### Python Dependencies

```bash
pip install -r requirements.txt
# or
pip install requests email-parser python-magic dnspython
```

---

## Lab Setup

### Step 1 — Obtain Phishing Email Samples

**Option A — Use the provided sample:**
The file `samples/sample-phishing-headers.txt` contains a realistic (but fictional) phishing email for practice.

**Option B — Download real phishing samples (safely):**
- **PhishTank** — https://phishtank.org (reported phishing URLs)
- **MalwareBazaar** — https://bazaar.abuse.ch (filter for email samples)
- **OpenPhish** — https://openphish.com

> **Safety Rule:** Never click links in phishing emails. Always analyze them in a VM with network isolation.

### Step 2 — Set Up API Keys

Create a `.env` file in this project directory (never commit this file):

```bash
cat > .env <<EOF
VIRUSTOTAL_API_KEY=your_vt_api_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
URLSCAN_API_KEY=your_urlscan_key_here
EOF
```

Get free API keys:
- VirusTotal: https://www.virustotal.com/gui/my-apikey (requires free account)
- AbuseIPDB: https://www.abuseipdb.com/account/api (requires free account)
- URLScan.io: https://urlscan.io/user/signup

---

## Project Steps

### Step 1 — Read and Parse Raw Email Headers

Open the phishing email in a text editor or email client:
- **Linux/Kali:** `cat samples/sample-phishing-headers.txt`
- **Outlook:** File > Properties > Internet Headers
- **Gmail:** Three dots > Show Original

Key headers to analyze:

| Header | Purpose |
|---|---|
| `From:` | Display name (easily spoofed) |
| `Return-Path:` | Where bounces go (often reveals true domain) |
| `Received:` | Delivery chain — read **bottom to top** (oldest first) |
| `X-Originating-IP:` | Original sender IP (some clients include this) |
| `Received-SPF:` | SPF check result |
| `DKIM-Signature:` | Cryptographic signature (fail = spoofed) |
| `Authentication-Results:` | Combined SPF/DKIM/DMARC results |
| `X-Mailer:` | Email client/tool used to send |
| `Message-ID:` | Unique message identifier (domain part reveals sender) |

### Step 2 — Trace the Delivery Chain

Read the `Received:` headers from **bottom to top**:
- The **bottom-most** `Received:` header shows where the email originated
- The **top-most** `Received:` header shows where it was received by your mail server
- Look for IP addresses in brackets: `[1.2.3.4]`

```bash
# Use MXToolbox Header Analyzer (web):
# 1. Go to https://mxtoolbox.com/EmailHeaders.aspx
# 2. Paste the raw email headers
# 3. Review the header hop-by-hop analysis
```

**Expected Output:** A visual chain of mail servers. The first hop is the originating IP.

### Step 3 — Run the IOC Extractor

```bash
python3 tools/extract-iocs.py samples/sample-phishing-headers.txt
```

The script extracts and outputs:
- All URLs (raw and decoded)
- All IP addresses
- All domain names
- All email addresses
- SHA256 hash of any attachments

**Expected Output:**
```
=== IOC Extraction Results ===
File: samples/sample-phishing-headers.txt

[URLs]
http://securelogin-update.xyz/login?token=abc123
https://drive.google.com.fake-domain.net/doc

[IPs]
185.234.219.45
192.168.1.1 (RFC1918 — internal, skip)

[Domains]
securelogin-update.xyz
fake-domain.net
m365-helpdesk.info

[Email Addresses]
it-support@securelogin-update.xyz
noreply@m365-helpdesk.info
```

### Step 4 — Enrich IOCs with VirusTotal

```bash
python3 tools/check-virustotal.py --ioc-file iocs.txt --output enriched-iocs.csv
```

Or check manually:
- Go to https://www.virustotal.com
- Enter each IP, domain, or URL in the search box
- Note: Detection rate, categories, community score

**Expected Output:** A CSV with each IOC enriched with VT detection counts and categories.

### Step 5 — Check IPs with AbuseIPDB

Go to https://www.abuseipdb.com/check/[IP] or use the API in `check-virustotal.py`:

For each originating IP, note:
- Abuse confidence score (0–100%)
- Country of origin
- Last reported date
- Categories of abuse (phishing, spam, brute force)

### Step 6 — Analyze URLs Safely with URLScan.io

```
1. Go to https://urlscan.io
2. Enter the suspicious URL in the "Scan" field
3. Choose "Public" visibility
4. Review the screenshot, DNS lookups, HTTP requests made by the page
5. Look for credential harvesting forms, redirects, brand impersonation
```

> **Safety:** URLScan.io visits the URL in a sandbox — you never click it directly.

### Step 7 — Check SPF/DKIM/DMARC (Email Authentication)

```bash
# Check SPF record for the sender domain
dig TXT securelogin-update.xyz | grep spf

# Check DMARC record
dig TXT _dmarc.securelogin-update.xyz

# Use MXToolbox:
# https://mxtoolbox.com/spf.aspx
# https://mxtoolbox.com/dmarc.aspx
```

**Indicators of a spoofed or malicious domain:**
- No SPF record or `~all` (softfail) instead of `-all`
- No DMARC record
- DKIM signature missing or failed
- Domain registered recently (check WHOIS)

### Step 8 — Compile IOC Report and Blocklist

Using `solutions/ioc-report-template.md`, document all findings.

Create an IP/domain blocklist for the email gateway:

```bash
# Example blocklist entries
cat > blocklist.txt <<EOF
# MarkKings Group LLC Phishing Blocklist
# Generated: $(date)
# Analyst: Akam Dasi

# Domains
securelogin-update.xyz
m365-helpdesk.info
fake-domain.net

# IPs
185.234.219.45
EOF
```

---

## Expected Deliverables

- [ ] Completed IOC report (`solutions/ioc-report-template.md` filled in)
- [ ] `enriched-iocs.csv` from VirusTotal checker
- [ ] `blocklist.txt` for email gateway
- [ ] MITRE ATT&CK technique mapping (minimum 3 techniques)
- [ ] Screenshots of VirusTotal, AbuseIPDB, URLScan.io results

---

## Common Troubleshooting

| Problem | Solution |
|---|---|
| Python script fails to parse .eml | Check file encoding: `file email.eml`; try `--encoding utf-8` flag |
| VirusTotal API rate limit | Free API allows 4 requests/min; the script adds delays automatically |
| No IOCs extracted | Ensure you're using the raw headers file, not a forwarded copy |
| URLScan.io returns "unclean" result | Some phishing pages detect scanners; note the scan ID for the report |
| Domain shows "no results" on VT | Very new phishing domains may not be in VT yet; use WHOIS age check |

---

## References

- [PhishTank](https://phishtank.org) — Community phishing URL database
- [VirusTotal](https://www.virustotal.com) — Multi-engine file/URL/IP analysis
- [AbuseIPDB](https://www.abuseipdb.com) — IP abuse reporting database
- [URLScan.io](https://urlscan.io) — Safe website sandbox scanner
- [MXToolbox Email Headers](https://mxtoolbox.com/EmailHeaders.aspx) — Header decoder
- [MITRE ATT&CK — Phishing (T1566)](https://attack.mitre.org/techniques/T1566/)
- [RFC 5321 — SMTP Protocol](https://tools.ietf.org/html/rfc5321)

---

*MarkKings Group LLC | By Akam Dasi | Project 05 — Phishing Email Analysis and IOC Extraction*
