# Threat Hunt Report

> **MarkKings Group LLC | By Akam Dasi**
> Project 08 — Threat Hunting Exercise

---

## Hunt Information

| Field | Value |
|---|---|
| **Hunt ID** | TH-08-[YYYYMMDD]-[###] |
| **Hunt Date** | [YYYY-MM-DD] |
| **Hunter** | Akam Dasi |
| **Organization** | MarkKings Group LLC |
| **Duration** | [X hours] |
| **Hunting Framework** | PEAK (Prepare, Execute, Analyze, Keep) |
| **Threat Intel Source** | ISAC / Public Intel / Internal |

---

## Threat Context

**Threat Intelligence Summary:**
> Threat intelligence from [Source] indicates adversaries targeting [Industry] are using Living-off-the-Land (LotL) techniques including PowerShell encoding, certutil downloads, WMI execution, and BITSAdmin persistence to evade endpoint detection tools.

**Relevant MITRE ATT&CK Techniques:**

| Technique | ID | Priority | Prevalence |
|---|---|---|---|
| PowerShell | T1059.001 | HIGH | Very Common |
| Windows Management Instrumentation | T1047 | HIGH | Common |
| Ingress Tool Transfer via certutil | T1105 | HIGH | Common |
| BITS Jobs | T1197 | MEDIUM | Common |
| System Binary Proxy Execution | T1218 | MEDIUM | Common |
| Scheduled Task Persistence | T1053.005 | HIGH | Very Common |
| Registry Run Key Persistence | T1547.001 | HIGH | Very Common |

---

## Hunt 1 — PowerShell Encoded Commands

### Hypothesis
> "Adversaries targeting our sector use PowerShell -EncodedCommand to execute malicious payloads while bypassing string-based detection rules that look for keywords like 'IEX' or 'DownloadString' in plaintext."

**MITRE ATT&CK:** T1059.001 — Command and Scripting Interpreter: PowerShell

### Hunting Queries Used

**OSQuery:**
```sql
SELECT name, pid, cmdline, parent
FROM processes
WHERE name LIKE '%powershell%'
AND cmdline LIKE '%-enc%';
```

**Splunk SPL:**
```spl
index=sysmon EventCode=1 Image="*\\powershell.exe"
| where match(CommandLine, "(?i)-enc\s|-EncodedCommand")
| table _time, Computer, User, CommandLine, ParentImage
```

### Evidence Found

| # | Timestamp | Host | Evidence | Verdict |
|---|---|---|---|---|
| 1 | | | | [ ] True Positive  [ ] False Positive |
| 2 | | | | |

### Findings

- [ ] **Malicious:** Encoded command decodes to [describe payload]
- [ ] **Benign:** Encoded commands from legitimate admin tools (e.g., Chocolatey, Ansible)
- [ ] **Simulation detected:** lotl-simulator.ps1 artifacts visible

### New Detection Rule Created

**Rule Name:** PS-EncodedCommand-Detection

**SPL:**
```spl
index=sysmon EventCode=1 Image="*\\powershell.exe"
| where match(CommandLine, "(?i)-EncodedCommand|-enc\s[A-Za-z0-9+/=]{50,}")
| eval alert_name = "PowerShell Encoded Command"
| stats count by Computer, User, CommandLine
| where count > 0
```

**Alert Settings:** Real-time, trigger on any result, notify SOC

---

## Hunt 2 — Certutil Abuse

### Hypothesis
> "Attackers use certutil.exe — a legitimate Windows certificate utility — to download files from the internet or decode base64-encoded payloads, bypassing controls that only block known malware downloaders."

**MITRE ATT&CK:** T1105, T1059.003

### Hunting Queries Used

**OSQuery:**
```sql
SELECT name, pid, cmdline, start_time
FROM processes
WHERE lower(name) LIKE '%certutil%';
```

**Splunk SPL:**
```spl
index=sysmon EventCode=1 Image="*\\certutil.exe"
| where match(CommandLine, "(?i)(-urlcache|-decode|-decodehex)")
| table _time, Computer, User, CommandLine
```

### Evidence Found

| # | Timestamp | Host | Command Line | Verdict |
|---|---|---|---|---|
| 1 | | | `certutil -decode sim-payload.b64 sim-payload-decoded.txt` | Simulation |
| 2 | | | | |

### New Detection Rule Created

**Rule Name:** Certutil-Download-Decode

**SPL:**
```spl
index=sysmon EventCode=1 Image="*\\certutil.exe"
| where match(CommandLine, "(?i)(-urlcache|-decode|-encode|-f\s)")
| eval alert_name = "Certutil Abuse - " + CommandLine
| table _time, Computer, User, CommandLine, ParentImage
```

---

## Hunt 3 — WMI Process Execution

### Hypothesis
> "LotL actors use WMI (Windows Management Instrumentation) to execute payloads and establish persistence because WMI is enabled by default, trusted by AV, and can operate remotely without dropping files."

**MITRE ATT&CK:** T1047

### Hunting Queries Used

**OSQuery:**
```sql
SELECT p.name, p.pid, p.cmdline, pp.name AS parent_name
FROM processes p
JOIN processes pp ON p.parent = pp.pid
WHERE pp.name = 'WmiPrvSE.exe';
```

**Splunk SPL:**
```spl
index=sysmon EventCode=1
| where match(ParentImage, "(?i)WmiPrvSE\.exe")
| table _time, Computer, User, Image, CommandLine, ParentImage
```

### Evidence Found

| # | Timestamp | Host | Spawned Process | Verdict |
|---|---|---|---|---|
| 1 | | | cmd.exe (from simulation) | Simulation |
| 2 | | | | |

---

## Hunt 4 — Scheduled Task Persistence

### Hypothesis
> "Adversaries create scheduled tasks with names mimicking legitimate Windows maintenance tasks to establish persistence that survives reboots."

**MITRE ATT&CK:** T1053.005

### Evidence Found

| Task Name | Action | Created By | Verdict |
|---|---|---|---|
| SIMULATION-WindowsUpdateHelper | powershell.exe -WindowStyle Hidden | Simulation | Simulation |
| | | | |

---

## Hunt 5 — Registry Run Key Persistence

### Hypothesis
> "Malware adds executable paths to Registry Run keys to ensure execution on every user login."

**MITRE ATT&CK:** T1547.001

### Evidence Found

| Registry Path | Key Name | Value | Verdict |
|---|---|---|---|
| HKCU\...\Run | SIMULATION-SecurityUpdateHelper | C:\Windows\Temp\SIMULATION-NOT-REAL.exe | Simulation |
| | | | |

---

## Hunt Summary

| Hunt | Technique | Artifacts Found | True Positives | New Rules Created | Status |
|---|---|---|---|---|---|
| 1 | PowerShell Encoded | [#] | [#] | 1 | Complete |
| 2 | Certutil Abuse | [#] | [#] | 1 | Complete |
| 3 | WMI Execution | [#] | [#] | 1 | Complete |
| 4 | Scheduled Task | [#] | [#] | 1 | Complete |
| 5 | Registry Persistence | [#] | [#] | 1 | Complete |

---

## New Detection Rules Summary

| Rule Name | Technique | SPL Location | Priority |
|---|---|---|---|
| PS-EncodedCommand-Detection | T1059.001 | queries/splunk-hunting.spl | HIGH |
| Certutil-Download-Decode | T1105 | queries/splunk-hunting.spl | HIGH |
| WMI-Process-Spawn | T1047 | queries/splunk-hunting.spl | HIGH |
| SuspiciousScheduledTask | T1053.005 | queries/splunk-hunting.spl | HIGH |
| RegistryRunKeyMod | T1547.001 | queries/splunk-hunting.spl | HIGH |

---

## Lessons Learned

| Observation | Recommendation |
|---|---|
| All simulated artifacts detected by OSQuery + Splunk | Deploy OSQuery as persistent agent on all endpoints |
| Encoded PowerShell hardest to analyze | Add base64 decode enrichment to SIEM pipeline |
| WMI artifacts only visible in Sysmon EID 1 | Ensure Sysmon is deployed everywhere |
| Registry changes require Sysmon EID 13 | Verify Sysmon config includes registry monitoring |

---

## Sign-Off

| Role | Name | Date |
|---|---|---|
| Threat Hunter | Akam Dasi | |
| SOC Lead | | |

---

*MarkKings Group LLC | By Akam Dasi | Project 08 — Threat Hunt Report Template*
