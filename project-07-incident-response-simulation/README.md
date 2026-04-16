# Project 07 — Incident Response Simulation

> **MarkKings Group LLC | By Akam Dasi**
> **Difficulty:** ★★★ Advanced | **Estimated Time:** 6–10 Hours

---

## Scenario

It's 3:00 AM. Your SIEM fires an alert: unusual outbound traffic from a Windows workstation to an IP address in Eastern Europe on a non-standard port. You are the on-call SOC Analyst at MarkKings Group LLC. You must triage the alert, contain the potential threat, identify the attack through Windows Event Log analysis, eradicate any persistence mechanisms, recover the system, and document the incident following the NIST SP 800-61 Incident Response lifecycle.

---

## Learning Objectives

By completing this project you will be able to:
- Triage a security alert and determine if it is a true positive
- Contain a compromised Windows host by network isolation
- Collect and analyze Windows Event Logs for attacker activity
- Use Splunk to search for key Windows Event IDs (4624, 4672, 7045, 4698)
- Collect forensic artifacts using PowerShell
- Identify and remove malicious persistence (registry, scheduled task, service)
- Complete a NIST SP 800-61 compliant incident report
- Build an attacker timeline from evidence

---

## Prerequisites

| Requirement | Details |
|---|---|
| VM Software | VirtualBox or VMware |
| Victim VM | Windows 10 or Windows Server 2019 |
| SIEM | Splunk Enterprise (Trial or Free) |
| Tools | Sysmon (by Sysinternals) |
| Tools | PowerShell 5.1+ (built-in to Windows) |
| Knowledge | Basic Windows Event Log concepts, PowerShell basics |

---

## Lab Setup

### Step 1 — Configure Windows VM

1. Install Windows 10 or Server 2019 in VirtualBox
2. Ensure PowerShell execution is allowed:
   ```powershell
   Set-ExecutionPolicy RemoteSigned -Force
   ```
3. Disable Windows Defender temporarily for lab (it may flag Sysmon simulation):
   - Windows Security > Virus & Threat Protection > Settings > Turn off Real-time protection

### Step 2 — Install Sysmon

```powershell
# Run scripts/install-sysmon.ps1 (from Project 10)
# OR manually:
.\Sysmon64.exe -accepteula -i sysmonconfig.xml
```

See Project 10 `setup/install-sysmon.ps1` for the automated installation script.

### Step 3 — Install and Configure Splunk

1. Download and install Splunk Enterprise from https://www.splunk.com/download
2. Run Splunk and access at `http://localhost:8000`
3. Forward Windows Event Logs and Sysmon logs to Splunk:
   - Install Splunk Universal Forwarder on Windows VM
   - Or use Splunk's built-in monitor input to read log files

---

## Incident Scenario Setup (Simulate the Attack)

Before starting the IR exercise, set up the simulated attack evidence:

```powershell
# Run as Administrator in PowerShell:
# This simulates attacker persistence artifacts for you to find and remove

# 1. Create a malicious-looking scheduled task
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-WindowStyle Hidden -Command 'while($true){Start-Sleep 60}'"
$Trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "WindowsUpdateHelper" -Action $Action -Trigger $Trigger -RunLevel Highest -Force

# 2. Create a suspicious registry run key
New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" `
    -Name "SecurityUpdate" `
    -Value "C:\Windows\Temp\update.exe" `
    -PropertyType String -Force

# 3. Write a fake suspicious file
echo "SIMULATED MALWARE - LAB ONLY" > "C:\Windows\Temp\update.exe"
```

---

## Incident Response Steps

### Phase 1 — Triage (15–30 minutes)

**Objective:** Determine if the alert is a True Positive.

```powershell
# Run the triage script (collects all initial evidence)
.\scripts\triage.ps1
```

Manual checks:
```powershell
# Check current network connections
netstat -ano | findstr ESTABLISHED
netstat -ano | findstr LISTEN

# Map PIDs to processes
Get-Process | Format-Table Name, Id, CPU, WorkingSet

# Check for suspicious outbound connections
Get-NetTCPConnection -State Established | Where-Object {$_.RemoteAddress -notmatch "^(10\.|192\.168|127\.)"}
```

**Expected Output:** Network connections list. Look for connections to unusual foreign IPs on non-standard ports (not 80, 443, 53).

**Triage Questions to Answer:**
- Is the alert still active (connection still established)?
- What process has the outbound connection (PID → process name)?
- Is the process signed by a trusted publisher?
- Is the remote IP known in threat intelligence?
- Are there other anomalous events in the same time window?

**True Positive Indicators:**
- Unsigned process connecting to an unusual external IP
- Process running from unusual path (e.g., `C:\Windows\Temp\`, `%APPDATA%`)
- Process named to look like a system process but in the wrong location
- Connection on a non-standard port to a non-CDN/cloud IP

---

### Phase 2 — Containment (10–20 minutes)

**Objective:** Prevent the attacker from taking further action.

**Network Isolation (VirtualBox):**
1. Right-click VM > Settings > Network
2. Change Adapter 1 from NAT/Bridged to **Host-Only Adapter**
3. This cuts internet access while keeping you able to analyze the machine

**Windows Firewall Block:**
```powershell
# Block all outbound to the suspicious IP
$BadIP = "185.234.219.45"  # Replace with actual suspicious IP
New-NetFirewallRule -DisplayName "IR-BLOCK-C2" -Direction Outbound `
    -RemoteAddress $BadIP -Action Block -Protocol Any -Enabled True
```

**Document containment time:** Record exact timestamp when system was isolated.

---

### Phase 3 — Identification (2–4 hours)

**Objective:** Determine what happened, how, and what was accessed.

#### 3.1 Export Windows Event Logs

```powershell
# Run the event log query script
.\scripts\event-log-queries.ps1
```

#### 3.2 Analyze Key Event IDs in Splunk

After forwarding logs to Splunk, run these queries (adapt from Project 04 SPL):

**Successful Logons:**
```
index=wineventlog EventCode=4624 | table _time, Account_Name, Logon_Type, Source_Network_Address
```

**Special Privilege Logons:**
```
index=wineventlog EventCode=4672 | table _time, Account_Name, host
```

**New Services Installed:**
```
index=wineventlog EventCode=7045 | table _time, Service_Name, Service_File_Name, Service_Account
```

**Scheduled Tasks Created:**
```
index=wineventlog EventCode=4698 | table _time, Task_Name, Task_Content
```

#### 3.3 Key Event IDs Reference

| Event ID | Log | Description | Attacker Use |
|---|---|---|---|
| 4624 | Security | Successful logon | Track attacker access |
| 4625 | Security | Failed logon | Brute force attempts |
| 4634/4647 | Security | Account logoff | Session duration |
| 4672 | Security | Special privileges assigned | Admin/SYSTEM logon |
| 4688 | Security | New process created (if auditing on) | Command execution |
| 4698 | Security | Scheduled task created | Persistence |
| 4720 | Security | User account created | Attacker backdoor user |
| 4732 | Security | Added to security group | Privilege escalation |
| 7045 | System | New service installed | Persistence |
| 1 | Sysmon | Process creation (with hash) | Malware execution |
| 3 | Sysmon | Network connection | C2 communication |
| 11 | Sysmon | FileCreate | Dropped malware |
| 13 | Sysmon | Registry key set | Registry persistence |

#### 3.4 Forensic Artifact Collection

```powershell
# Collect all artifacts at once
.\scripts\triage.ps1
```

---

### Phase 4 — Eradication (30–60 minutes)

**Objective:** Remove all attacker artifacts from the system.

```powershell
# Remove malicious scheduled task
Unregister-ScheduledTask -TaskName "WindowsUpdateHelper" -Confirm:$false

# Remove registry run key
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" `
    -Name "SecurityUpdate" -Force -ErrorAction SilentlyContinue

# Remove suspicious files
Remove-Item "C:\Windows\Temp\update.exe" -Force -ErrorAction SilentlyContinue

# Remove the C2 firewall block (replaced by clean rebuild)
Remove-NetFirewallRule -DisplayName "IR-BLOCK-C2" -ErrorAction SilentlyContinue
```

**Verify eradication:**
```powershell
# Confirm scheduled task is gone
Get-ScheduledTask | Where-Object {$_.TaskName -eq "WindowsUpdateHelper"}
# Should return nothing

# Confirm registry key is gone
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" | Select SecurityUpdate
# Should return no value

# Run a fresh triage to confirm clean state
.\scripts\triage.ps1
```

---

### Phase 5 — Recovery (20–30 minutes)

1. If VM snapshots were taken before the incident: **Restore to clean snapshot**
2. Re-enable Windows Defender
3. Re-enable network connectivity (remove network isolation)
4. Verify system functioning normally
5. Confirm all legitimate services are operational

---

### Phase 6 — Lessons Learned

Complete the NIST IR Report in `solutions/nist-ir-report-template.md`.

Key questions to answer:
- What was the initial attack vector (how did attacker get in)?
- How long was the attacker on the network (dwell time)?
- What data could have been accessed?
- What detection controls failed?
- What new controls should be implemented?

---

## Expected Deliverables

- [ ] Completed NIST SP 800-61 IR report
- [ ] Attacker timeline (solutions/attacker-timeline-template.md)
- [ ] Forensic artifact collection from triage.ps1
- [ ] Event log CSV exports from event-log-queries.ps1
- [ ] Evidence of eradication (before/after screenshots)
- [ ] Splunk search screenshots for all 4 key Event IDs

---

## Common Troubleshooting

| Problem | Solution |
|---|---|
| PowerShell scripts won't run | `Set-ExecutionPolicy Bypass -Scope Process` |
| Sysmon not logging | Check Sysmon service: `sc query sysmon64`; restart: `sc start sysmon64` |
| Events not appearing in Splunk | Check Universal Forwarder status; verify inputs.conf |
| triage.ps1 fails on certain commands | Run as Administrator; some cmdlets require elevation |
| Scheduled task not found for cleanup | Normal if you're working from a snapshot |

---

## References

- [NIST SP 800-61 Computer Security Incident Handling Guide](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final)
- [Windows Security Event IDs (Microsoft)](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/security-auditing-overview)
- [Sysinternals Sysmon](https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [SANS Incident Response Process](https://www.sans.org/white-papers/incident-handlers-handbook/)
- [SwiftOnSecurity Sysmon Config](https://github.com/SwiftOnSecurity/sysmon-config)

---

*MarkKings Group LLC | By Akam Dasi | Project 07 — Incident Response Simulation*
