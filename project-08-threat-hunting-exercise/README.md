# Project 08 — Threat Hunting Exercise

> **MarkKings Group LLC | By Akam Dasi**
> **Difficulty:** ★★★ Advanced | **Estimated Time:** 5–8 Hours

---

## Scenario

Threat intelligence from a trusted ISAC indicates that adversaries are actively targeting organizations in MarkKings Group LLC's industry sector using "Living-off-the-Land" (LotL) techniques. LotL attacks use built-in operating system tools (PowerShell, WMI, certutil, bitsadmin) to avoid detection by security tools looking for unknown malware. Your mission: proactively hunt for evidence of LotL techniques in your environment before any alert fires.

---

## Learning Objectives

By completing this project you will be able to:
- Formulate a hypothesis-driven threat hunt
- Install and use OSQuery to query system state via SQL
- Simulate LotL attack techniques safely in a lab environment
- Ingest OSQuery logs into Splunk and write detection SPL queries
- Create and document threat hunt cases following structured methodology
- Build new detection rules based on hunt findings

---

## Prerequisites

| Requirement | Details |
|---|---|
| VM | Windows 10 or Server 2019 |
| SIEM | Splunk Enterprise (from Project 04/07) |
| Tools | OSQuery 5.x — https://osquery.io |
| Tools | Sysmon (from Project 07) |
| PowerShell | Version 5.1+ (built-in) |
| Knowledge | SQL basics, Splunk SPL, MITRE ATT&CK framework |

---

## Lab Setup

### Step 1 — Install OSQuery on Windows

1. Download OSQuery from https://osquery.io/downloads/official/5.x.x
2. Run the `.msi` installer as Administrator
3. Verify installation:
   ```cmd
   osqueryi --version
   ```
4. Start the interactive shell:
   ```cmd
   osqueryi
   ```

### Step 2 — Configure OSQuery Daemon (osqueryd)

```cmd
# Start osqueryd as a service (run as Administrator)
sc start osqueryd
# OR
osqueryd --flagfile="C:\Program Files\osquery\osquery.flags"
```

Create `osquery.flags` configuration:
```
--logger_plugin=filesystem
--logger_path=C:\ProgramData\osquery\logs
--schedule_splay_percent=10
--config_plugin=filesystem
--config_path=C:\Program Files\osquery\osquery.conf
```

### Step 3 — Forward OSQuery Logs to Splunk

1. Install Splunk Universal Forwarder on the Windows VM (see Project 10)
2. Add an `inputs.conf` entry to monitor OSQuery logs:
   ```
   [monitor://C:\ProgramData\osquery\logs\osqueryd.results.log]
   index = osquery
   sourcetype = osquery:results
   ```
3. Or manually upload OSQuery log files to Splunk

---

## Hunt Methodology: PEAK Framework

| Phase | Description |
|---|---|
| **P — Prepare** | Research threat, identify hunting hypothesis |
| **E — Execute** | Run queries to find evidence |
| **A — Analyze** | Review results, identify anomalies |
| **K — Keep** | Document findings, create detection rules |

---

## Project Steps

### Step 1 — Research LotL Techniques (MITRE ATT&CK)

Visit https://attack.mitre.org and research:

| Technique | ID | Tool | Common Use |
|---|---|---|---|
| PowerShell | T1059.001 | powershell.exe | Encoded commands, downloads, C2 |
| Windows Management Instrumentation | T1047 | wmic.exe | Remote execution, persistence |
| Certutil | T1105 | certutil.exe | Download files, decode base64 |
| BITSAdmin | T1197 | bitsadmin.exe | Download/upload via BITS service |
| Regsvr32 | T1218.010 | regsvr32.exe | Execute DLLs without detection |
| MSHTA | T1218.005 | mshta.exe | Execute HTA files |
| Rundll32 | T1218.011 | rundll32.exe | Execute DLL-based payloads |

---

### Step 2 — Formulate Hunt Hypotheses

For each technique, write a hypothesis:

**Hypothesis 1:**
> "Threat actors targeting our sector are using certutil.exe to download malicious payloads from the internet. We may find evidence of unusual certutil execution with download arguments."

**Hypothesis 2:**
> "Adversaries may be using PowerShell with encoded commands (-EncodedCommand) to evade script-based detection. We will hunt for base64-encoded PowerShell execution."

**Hypothesis 3:**
> "WMI is being used to spawn processes on remote or local systems. We will hunt for WMI-spawned processes with unusual parent-child relationships."

---

### Step 3 — Simulate LotL Techniques (Lab)

Run the simulation script to create hunt targets:

```powershell
# Run the lab simulator (safe simulation only)
Set-ExecutionPolicy Bypass -Scope Process
.\simulate\lotl-simulator.ps1
```

The simulator performs:
- certutil download simulation (from local HTTP server, not internet)
- WMI process spawning
- BITSAdmin download simulation
- PowerShell encoded command execution

---

### Step 4 — Run OSQuery Hunting Queries

Launch the OSQuery interactive shell:
```cmd
osqueryi
```

Run queries from `queries/osquery-hunting.sql`:

**PowerShell processes:**
```sql
SELECT name, pid, path, cmdline, parent, start_time
FROM processes
WHERE name = 'powershell.exe';
```

**certutil network connections:**
```sql
SELECT p.name, p.cmdline, n.remote_address, n.remote_port
FROM processes p
JOIN process_open_sockets n ON p.pid = n.pid
WHERE p.name LIKE '%certutil%';
```

See the full query set in `queries/osquery-hunting.sql`.

**Expected Output:** Tables showing running processes, their command lines, and network connections. Any PowerShell process with `-EncodedCommand` or `-Enc` in cmdline is a finding.

---

### Step 5 — Hunt in Splunk with SPL

Run queries from `queries/splunk-hunting.spl` in Splunk:

```spl
# PowerShell encoded commands
index=sysmon EventCode=1 Image="*powershell.exe*"
| where match(CommandLine, "(?i)-enc\s|EncodedCommand")
| table _time, Computer, User, CommandLine, ParentImage
```

See the full SPL hunt query set in `queries/splunk-hunting.spl`.

---

### Step 6 — Document Findings

For each technique hunted, document in `solutions/threat-hunt-report-template.md`:

| Field | Example |
|---|---|
| Hypothesis | "Certutil being used to download payloads" |
| Hunting Query | `SELECT name, cmdline FROM processes WHERE name LIKE '%certutil%'` |
| Evidence Found | certutil.exe -decode base64file.txt output.exe (from simulation) |
| Verdict | True Positive (simulation detected — good!) |
| New Detection Rule | Sysmon + Splunk alert for certutil with -decode or -urlcache |

---

## Expected Deliverables

- [ ] Completed threat hunt report (`solutions/threat-hunt-report-template.md`)
- [ ] OSQuery results screenshots for at least 3 techniques
- [ ] Splunk screenshots showing SPL hunt queries run
- [ ] At least 2 new detection rules created in Splunk
- [ ] Simulator script run and artifacts visible in OSQuery output

---

## Common Troubleshooting

| Problem | Solution |
|---|---|
| `osqueryi` not recognized | Add OSQuery to PATH or use full path: `"C:\Program Files\osquery\osqueryi.exe"` |
| OSQuery returns empty results | Simulation must be running; use `--interval=0` flag for immediate results |
| Sysmon not logging process creation | Event ID 1 auditing must be in Sysmon config; check `sysmon-config.xml` |
| Splunk shows no OSQuery data | Check log path in `inputs.conf`; verify osqueryd is writing to `osqueryd.results.log` |
| PowerShell encoded command errors | Use `-ExecutionPolicy Bypass` when running the simulator |

---

## References

- [OSQuery Documentation](https://osquery.readthedocs.io/)
- [OSQuery Table Reference](https://osquery.io/schema/)
- [MITRE ATT&CK — Living off the Land](https://attack.mitre.org/tactics/TA0005/)
- [LOLBAS Project — LotL Binary Reference](https://lolbas-project.github.io/)
- [Threat Hunting with OSQuery (SANS)](https://www.sans.org/white-papers/40100/)

---

*MarkKings Group LLC | By Akam Dasi | Project 08 — Threat Hunting Exercise*
