# Project 04 — SIEM Log Analysis and Alert Tuning

> **MarkKings Group LLC | By Akam Dasi**
> **Difficulty:** ★★ Intermediate | **Estimated Time:** 4–6 Hours

---

## Scenario

Your SOC received 2,000 alerts overnight. Leadership wants answers: Which are real threats? What attacked us? What can we suppress? As a SOC Analyst Level 2 at MarkKings Group LLC, you will ingest the BOTS (Boss of the SOC) v1 dataset into Splunk, write detection queries using SPL, identify real threats in the noise, and build a dashboard that provides continuous situational awareness.

---

## Learning Objectives

By completing this project you will be able to:
- Ingest log data into Splunk and explore sourcetypes
- Write SPL (Splunk Processing Language) queries for threat detection
- Identify failed login patterns, Nmap scans, web attacks (SQLi, directory traversal)
- Build a Splunk dashboard from XML
- Write tuned detection rules with threshold-based alerting
- Produce a professional threat summary report

---

## Prerequisites

| Requirement | Details |
|---|---|
| Software | Splunk Enterprise (Free Trial) or Splunk Developer license |
| Dataset | BOTS v1 Dataset (link below) |
| RAM | Minimum 8 GB recommended for Splunk + dataset |
| Disk Space | At least 15 GB free (dataset ~3 GB) |
| OS | Any (Windows, Linux, macOS) |
| Knowledge | Basic Splunk UI navigation helpful |

---

## Lab Setup

### Step 1 — Install Splunk Enterprise

1. Download Splunk Enterprise from https://www.splunk.com/en_us/download.html
2. Sign up for a free account (no credit card required)
3. Install Splunk on your system:

**Linux:**
```bash
wget -O splunk.tgz "https://download.splunk.com/products/splunk/releases/LATEST/linux/splunk-LATEST-Linux-x86_64.tgz"
tar -xzf splunk.tgz -C /opt
/opt/splunk/bin/splunk start --accept-license
```

**Windows:** Run the `.msi` installer, follow wizard, accept license.

4. Access Splunk at: `http://localhost:8000`
5. Default credentials: `admin` / `changeme` (you'll be prompted to set a new password)

### Step 2 — Download the BOTS v1 Dataset

The Boss of the SOC v1 dataset is a realistic security dataset created by Splunk.

```bash
# Download BOTS v1 data app
# Visit: https://github.com/splunk/botsv1
# OR download from Splunk Base: https://splunkbase.splunk.com/

# Direct download (if available):
wget "https://s3.amazonaws.com/botsdataset/botsv1/splunk-pre-indexed/botsv1_data_set.tgz"
```

### Step 3 — Ingest BOTS Dataset into Splunk

**Method A — Pre-indexed dataset (recommended):**
1. Download the `botsv1_data_set.tgz` file
2. Extract it to `$SPLUNK_HOME/var/lib/splunk/defaultdb/db/`
3. Restart Splunk: `/opt/splunk/bin/splunk restart`
4. Data will appear under index `botsv1`

**Method B — Install as Splunk App:**
1. In Splunk UI: **Apps > Manage Apps > Install app from file**
2. Upload the downloaded `.tgz` file
3. Restart Splunk when prompted

### Step 4 — Verify Data is Loaded

In Splunk Search, run:
```
index=botsv1 | stats count by sourcetype | sort -count
```

**Expected Output:** A table showing all sourcetypes and their event counts. You should see `stream:http`, `suricata`, `WinEventLog`, `osquery`, etc.

---

## Project Steps

### Step 1 — Explore the Dataset

Start with broad queries to understand what data is available:

```spl
| metadata type=sourcetypes index=botsv1

index=botsv1 | stats count by sourcetype | sort -count

index=botsv1 earliest=-24h | stats count by host | sort -count
```

**Expected Output:** List of sourcetypes, hosts, and event counts. Document the time range of the dataset.

---

### Step 2 — Detect Failed Login Attempts

```spl
index=botsv1 sourcetype="WinEventLog:Security" EventCode=4625
| stats count by src_ip, user, dest
| sort -count
| head 20
```

Look for SSH brute force in Linux auth logs:
```spl
index=botsv1 sourcetype=linux_secure "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count as attempts by src_ip, user
| where attempts > 5
| sort -attempts
```

**Expected Output:** Table of source IPs with high failed login counts — a brute force attack in progress.

---

### Step 3 — Identify Nmap Scanning

```spl
index=botsv1 sourcetype="suricata"
| search alert.signature="*nmap*" OR alert.category="*scan*"
| stats count by src_ip, alert.signature
| sort -count
```

TCP SYN scan fingerprint:
```spl
index=botsv1 sourcetype="stream:tcp"
| stats dc(dest_port) as unique_ports count by src_ip
| where unique_ports > 50
| sort -unique_ports
```

**Expected Output:** The source IP performing the most port scanning against your environment.

---

### Step 4 — Find Web Application Attacks

SQL Injection in HTTP logs:
```spl
index=botsv1 sourcetype="stream:http"
| search uri_query="*SELECT*" OR uri_query="*UNION*" OR uri_query="*'+OR+*" OR form_data="*SELECT*"
| table _time, src_ip, dest_ip, http_method, uri_path, uri_query
| sort -_time
```

Directory traversal:
```spl
index=botsv1 sourcetype="stream:http"
| search uri_path="*../*" OR uri_path="*%2e%2e%2f*" OR uri_path="*/etc/passwd*"
| table _time, src_ip, uri_path, status
```

Web scanning (many 404s from one IP):
```spl
index=botsv1 sourcetype="stream:http" status=404
| stats count by src_ip
| where count > 20
| sort -count
```

---

### Step 5 — Build the Dashboard

Import the dashboard XML from `queries/dashboard.xml`:
1. In Splunk: **Dashboards > Create New Dashboard**
2. Choose **Classic Dashboards**
3. Click **Source** tab and paste the XML from `queries/dashboard.xml`
4. Save

**Dashboard Panels:**
- Failed Logins Over Time (line chart)
- Top Attacking IP Addresses (bar chart)
- Alert Severity Distribution (pie chart)
- Web Attack Types (table)
- Top Targeted Destinations (table)

---

### Step 6 — Write Detection Rules

See `queries/detection-queries.spl` for the full set of SPL detection queries.

To create a Splunk Alert from any query:
1. Run the SPL query in Splunk Search
2. Click **Save As > Alert**
3. Configure: Alert Name, Schedule, Trigger Conditions, Actions (email, webhook)

---

## Expected Deliverables

- [ ] Screenshots of dashboard with all 5 panels populated
- [ ] At least 3 SPL detection queries tested and producing results
- [ ] Completed threat summary report (`solutions/threat-summary-template.md`)
- [ ] Top attacking IP identified with evidence
- [ ] At least one Splunk Alert created and triggered

---

## Common Troubleshooting

| Problem | Solution |
|---|---|
| Splunk won't start | Check port 8000 not in use: `sudo lsof -i :8000`; check logs: `/opt/splunk/var/log/splunk/splunkd.log` |
| No events in botsv1 index | Verify index name: run `| eventcount index=botsv1`; re-check extraction path |
| SPL query returns no results | Check time range — set to "All Time"; verify sourcetype name spelling |
| Dashboard XML import fails | Ensure no extra whitespace at top of XML; validate XML syntax |
| Splunk trial expired | Use Splunk Free (500MB/day) or reset trial via Splunk account |

---

## References

- [Splunk Documentation](https://docs.splunk.com/Documentation/Splunk)
- [SPL Quick Reference](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual)
- [BOTS Dataset GitHub](https://github.com/splunk/botsv1)
- [Splunk Security Essentials App](https://splunkbase.splunk.com/app/3435)
- [MITRE ATT&CK — Brute Force (T1110)](https://attack.mitre.org/techniques/T1110/)

---

*MarkKings Group LLC | By Akam Dasi | Project 04 — SIEM Log Analysis and Alert Tuning*
