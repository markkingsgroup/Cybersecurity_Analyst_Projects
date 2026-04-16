# SOC Analyst Runbook — Security Monitoring Dashboard

**MarkKings Group LLC | By Akam Dasi**

---

## Overview

This runbook provides step-by-step response procedures for the five detection alerts configured in the MarkKings Group LLC home lab SIEM (Splunk). Each procedure follows the NIST SP 800-61 Incident Response lifecycle:

1. **Detect** — Alert fires in Splunk
2. **Triage** — Assess severity and confirm true/false positive
3. **Contain** — Limit blast radius
4. **Eradicate** — Remove the threat
5. **Recover** — Restore normal operations
6. **Document** — Record findings for lessons learned

**Lab Environment:**
| Component | IP |
|---|---|
| Splunk SIEM | 192.168.56.1:8000 |
| Windows Target | 192.168.56.101 |
| Linux Target | 192.168.56.102 |
| Kali (Attacker) | 192.168.56.100 |

**Splunk Indexes:** `wineventlog` | `sysmon` | `linux_logs`

---

## Alert Severity Matrix

| Alert | MITRE Technique | Default Severity | Escalate if... |
|---|---|---|---|
| SSH Brute Force | T1110.001 | HIGH | >50 attempts OR successful login follows |
| New Admin Account | T1136.001 | CRITICAL | Account was not change-ticket approved |
| Suspicious Process | T1059.001 / T1218 | HIGH | Payload downloads file or spawns shell |
| Unusual Outbound (C2) | T1071.001 / T1571 | HIGH | Regular beacon intervals detected |
| New Scheduled Task | T1053.005 | HIGH | Task runs encoded PS or downloads from URL |

---

## Runbook 1 — SSH Brute Force (T1110.001)

### Alert Criteria
- 10 or more failed SSH authentication attempts from the same source IP
- Window: 10 minutes
- Index: `linux_logs`

### Step 1 — Confirm the Alert

Open Splunk and run:

```spl
index=linux_logs earliest=-15m
(message="Failed password*" OR message="Invalid user*")
| rex field=message "from (?P<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count as failures by src_ip, host
| sort -failures
```

**Expected output:** Source IP with high failure count.

**Questions to answer:**
- [ ] Is the source IP internal (192.168.56.x) or external?
- [ ] What usernames were attempted?
- [ ] Did any attempt succeed? (check EID 4624 on Windows, `Accepted password` on Linux)

### Step 2 — Check for Successful Login After Failures

```spl
index=linux_logs earliest=-30m
(message="Accepted password*" OR message="Accepted publickey*")
| rex field=message "for (?P<user>\S+) from (?P<src_ip>\d+\.\d+\.\d+\.\d+)"
| table _time, host, user, src_ip
```

> **If a successful login exists after failures → escalate to CRITICAL immediately.**

### Step 3 — Assess Scope

```spl
index=linux_logs earliest=-1h
| rex field=message "from (?P<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats dc(host) as hosts_targeted, sum(eval(if(match(message,"Failed"),1,0))) as failures
  by src_ip
| sort -failures
```

Determine:
- How many hosts were targeted?
- Is this automated (hundreds of attempts/minute) or manual (slow and deliberate)?

### Step 4 — Contain

**Option A — Block at host firewall (immediate):**

```bash
# On the Linux target (192.168.56.102)
sudo ufw deny from <ATTACKER_IP> to any port 22
sudo ufw status
```

**Option B — Temporarily disable SSH (drastic):**

```bash
sudo systemctl stop sshd
sudo systemctl disable sshd
```

**Option C — Install fail2ban (persistent protection):**

```bash
sudo apt-get install -y fail2ban
sudo systemctl enable fail2ban --now
```

### Step 5 — Eradicate

1. If a successful login occurred, check for new files, cron jobs, or SSH authorized keys:

```bash
# Check for new authorized keys
find /home /root -name "authorized_keys" -newer /var/log/auth.log -ls

# Check crontab for new entries
crontab -l -u root
for user in $(cut -d: -f1 /etc/passwd); do crontab -l -u $user 2>/dev/null; done

# Check for new user accounts
lastlog | grep -v "Never"
grep -E ":[0-9]{4}:" /etc/passwd | awk -F: '{print $1, $3}'
```

2. Review shell history:

```bash
cat /root/.bash_history
cat /home/*/.bash_history
```

### Step 6 — Recover

```bash
# Re-enable SSH after blocking attacker
sudo systemctl start sshd

# If fail2ban installed, verify it's blocking
sudo fail2ban-client status sshd
```

### Step 7 — Document

Complete the SOC incident ticket:

| Field | Value |
|---|---|
| Incident ID | INC-YYYYMMDD-001 |
| Alert Name | SSH Brute Force |
| MITRE Technique | T1110.001 |
| Source IP | `<fill in>` |
| Attempts | `<count>` |
| Successful Login | Yes / No |
| Containment Action | `<fill in>` |
| Analyst | Akam Dasi |

---

## Runbook 2 — New Local Administrator Account Created (T1136.001)

### Alert Criteria
- Windows Event ID 4720 (account created) followed by 4732 (added to Administrators)
- Creator is not a known service account
- Index: `wineventlog`

### Step 1 — Confirm the Alert

```spl
index=wineventlog earliest=-30m (EventCode=4720 OR EventCode=4732)
| eval event=case(EventCode==4720,"Account Created",EventCode==4732,"Added to Group",true(),"Other")
| table _time, host, event, SubjectUserName, AccountName, GroupName
| sort _time
```

**Questions to answer:**
- [ ] Who created the account? (SubjectUserName)
- [ ] What is the new account name?
- [ ] Was this change-ticket approved?
- [ ] What group was the account added to?

### Step 2 — Correlate with Login Activity

```spl
index=wineventlog earliest=-1h EventCode=4624
  (AccountName="<new_account_name>")
| table _time, host, AccountName, IpAddress, LogonType
```

Check if the new account was immediately used. Logon Type 3 = network logon (suspicious).

### Step 3 — Identify Creator Account

```spl
index=wineventlog earliest=-2h EventCode=4624
  AccountName="<creator_account>"
| table _time, host, AccountName, IpAddress, LogonType
| sort _time
```

Determine if the creator account was recently compromised (e.g., logged in from unusual IP).

### Step 4 — Contain

**Disable the unauthorized account (on the Windows host via PowerShell):**

```powershell
# Run as Administrator on Windows target (192.168.56.101)
Disable-LocalUser -Name "<new_account_name>"
Get-LocalUser -Name "<new_account_name>" | Select Name, Enabled
```

**Remove from Administrators group:**

```powershell
Remove-LocalGroupMember -Group "Administrators" -Member "<new_account_name>"
```

### Step 5 — Eradicate

```powershell
# Check for associated scheduled tasks or services
Get-ScheduledTask | Where-Object { $_.Principal.UserId -like "*<new_account>*" }
Get-WmiObject Win32_Service | Where-Object { $_.StartName -like "*<new_account>*" }

# Fully remove account if unauthorized
Remove-LocalUser -Name "<new_account_name>"

# Reset creator account password if compromised
net user <creator_account> NewSecurePassword!@#
```

### Step 6 — Recover

1. Verify no unauthorized accounts remain:

```powershell
Get-LocalGroupMember -Group "Administrators"
```

2. Review all recent account changes:

```spl
index=wineventlog earliest=-24h (EventCode=4720 OR EventCode=4722 OR
  EventCode=4724 OR EventCode=4728 OR EventCode=4732)
| table _time, host, EventCode, SubjectUserName, AccountName, GroupName
| sort _time
```

### Step 7 — Document

| Field | Value |
|---|---|
| Incident ID | INC-YYYYMMDD-002 |
| Alert Name | New Admin Account Created |
| MITRE Technique | T1136.001 |
| New Account Name | `<fill in>` |
| Creator Account | `<fill in>` |
| Creator IP | `<fill in>` |
| Action Taken | Account disabled / deleted |
| Analyst | Akam Dasi |

---

## Runbook 3 — Suspicious Process Execution / LOLBin (T1059.001 / T1218)

### Alert Criteria
- Sysmon Event ID 1 with PowerShell obfuscation flags or LOLBin abuse patterns
- Index: `sysmon`

### Step 1 — Confirm the Alert

```spl
index=sysmon earliest=-30m EventCode=1
| where match(lower(CommandLine), "-enc|-encodedcommand|bypass|iex|certutil.*-decode|mshta.*http|regsvr32.*scrobj")
| table _time, host, User, Image, ParentImage, CommandLine, Hashes
| sort _time
```

**Questions to answer:**
- [ ] What is the full command line?
- [ ] What spawned the process (ParentImage)?
- [ ] What user ran it?
- [ ] Did it create any child processes or network connections?

### Step 2 — Decode Encoded Command

If `-EncodedCommand` or `-Enc` is present, decode the Base64 payload:

```powershell
# On analyst workstation (safe environment)
$encoded = "<paste_base64_here>"
[System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String($encoded))
```

Or on Linux:

```bash
echo "<base64_string>" | base64 -d | iconv -f UTF-16LE -t UTF-8
```

> Decode in an **isolated analysis environment** — never run decoded content.

### Step 3 — Check for Child Processes and Network Activity

```spl
index=sysmon earliest=-1h
  (ParentImage="*powershell*" OR ParentImage="*cmd*" OR ParentImage="*mshta*")
  (EventCode=1 OR EventCode=3)
| table _time, host, EventCode, Image, CommandLine, DestinationIp, DestinationPort
| sort _time
```

### Step 4 — Check for Dropped Files

```spl
index=sysmon earliest=-1h EventCode=11
  (TargetFilename="*\\Temp\\*" OR TargetFilename="*\\AppData\\*" OR TargetFilename="*\\Public\\*")
| table _time, host, User, Image, TargetFilename
| sort _time
```

### Step 5 — Contain

**If the process is still running:**

```powershell
# Identify the process
Get-Process | Where-Object { $_.Name -like "*powershell*" -or $_.Name -like "*mshta*" }

# Kill by PID
Stop-Process -Id <PID> -Force

# Block execution (AppLocker / Software Restriction Policy)
# Set-AppLockerPolicy -XmlPolicy .\block-powershell.xml
```

**If a file was dropped — quarantine it:**

```powershell
Move-Item -Path "C:\Temp\<suspicious_file>" -Destination "C:\Quarantine\<suspicious_file>.quarantined"
```

### Step 6 — Eradicate

1. Search for additional IOCs (file hash, URL):

```spl
index=sysmon
| where Hashes="<sha256_from_step1>"
| stats count by host
```

2. Check persistence mechanisms:

```powershell
# Scheduled tasks
Get-ScheduledTask | Where-Object { $_.Actions.Execute -like "*encoded*" }

# Registry run keys
Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
```

### Step 7 — Document

| Field | Value |
|---|---|
| Incident ID | INC-YYYYMMDD-003 |
| Alert Name | Suspicious Process Execution |
| MITRE Technique | T1059.001 / T1218 |
| Process | `<fill in>` |
| Parent Process | `<fill in>` |
| Decoded Command | `<fill in>` |
| Dropped File Hash | `<fill in>` |
| Action Taken | Process killed / file quarantined |
| Analyst | Akam Dasi |

---

## Runbook 4 — Unusual Outbound Connection / C2 Beacon (T1071.001 / T1571)

### Alert Criteria
- Sysmon Event ID 3: outbound connection to non-RFC1918 IP on non-standard port
- 3+ connections to the same external IP within 30 minutes
- Index: `sysmon`

### Step 1 — Confirm the Alert

```spl
index=sysmon earliest=-1h EventCode=3
| where NOT (match(DestinationIp, "^192\.168\.") OR match(DestinationIp, "^10\.") OR match(DestinationIp, "^127\."))
| where NOT (DestinationPort=80 OR DestinationPort=443 OR DestinationPort=53 OR DestinationPort=22)
| stats count, values(DestinationPort), min(_time) as first_seen, max(_time) as last_seen by SourceIp, DestinationIp, Image
| where count >= 3
| eval interval_seconds=(last_seen - first_seen) / count
```

**Questions to answer:**
- [ ] Is the destination IP known-malicious (check VirusTotal / AbuseIPDB)?
- [ ] Are connections at regular intervals (beacon pattern)?
- [ ] What process is making the connections?
- [ ] Has this IP communicated with other internal hosts?

### Step 2 — Threat Intelligence Lookup

Look up the destination IP:

```bash
# From Kali analyst machine
curl "https://www.virustotal.com/vtapi/v2/ip-address/report?apikey=YOUR_API_KEY&ip=<DEST_IP>"

# AbuseIPDB
curl -G "https://api.abuseipdb.com/api/v2/check" \
     --data-urlencode "ipAddress=<DEST_IP>" \
     -H "Key: YOUR_API_KEY" -H "Accept: application/json"

# Shodan (passive)
shodan host <DEST_IP>
```

### Step 3 — Analyze Beacon Pattern

```spl
index=sysmon EventCode=3 DestinationIp="<dest_ip>" earliest=-2h
| bucket _time span=1m
| stats count by _time
| eval time=strftime(_time, "%H:%M")
| table time, count
```

If count is consistently 1 per time bucket at regular intervals → strong C2 beacon indicator.

### Step 4 — Identify All Affected Hosts

```spl
index=sysmon EventCode=3 DestinationIp="<dest_ip>" earliest=-24h
| stats count, values(Image) as processes by host
```

### Step 5 — Contain

**Block destination IP at host-based firewall:**

```powershell
# Windows (run as admin on affected host)
New-NetFirewallRule -DisplayName "Block C2 IP" -Direction Outbound `
    -RemoteAddress "<dest_ip>" -Action Block -Protocol Any

# Verify
Get-NetFirewallRule -DisplayName "Block C2 IP"
```

```bash
# Linux
sudo iptables -A OUTPUT -d <dest_ip> -j DROP
sudo iptables-save | sudo tee /etc/iptables/rules.v4
```

**Isolate the host from network if active compromise is confirmed:**

In VirtualBox:
1. Open VM Settings → Network
2. Uncheck "Cable Connected" on all adapters
3. Reconnect only the host-only adapter for forensic investigation

### Step 6 — Eradicate the C2 Implant

```spl
index=sysmon EventCode=1
| where host="<affected_host>"
| stats count by Image, ParentImage, CommandLine
| sort -count
```

Look for the process responsible for C2 connections. Common C2 implants run from:
- `%TEMP%\` directories
- `%APPDATA%\Roaming\`
- `C:\Windows\Temp\`
- Masquerading as system processes (e.g., `svchost32.exe`, `explorer32.exe`)

### Step 7 — Document

| Field | Value |
|---|---|
| Incident ID | INC-YYYYMMDD-004 |
| Alert Name | Unusual Outbound / C2 Beacon |
| MITRE Technique | T1071.001 / T1571 |
| Affected Host | `<fill in>` |
| C2 IP:Port | `<fill in>` |
| Beacon Interval | `<fill in>` seconds |
| Implant Process | `<fill in>` |
| VT Detection Rate | `<fill in>` |
| Action Taken | IP blocked / host isolated / implant removed |
| Analyst | Akam Dasi |

---

## Runbook 5 — New Scheduled Task — Persistence (T1053.005)

### Alert Criteria
- Windows Event ID 4698 (scheduled task created)
- Creator is not SYSTEM / LOCAL SERVICE / NETWORK SERVICE
- Task definition contains suspicious indicators (PowerShell, encoded commands, URLs)
- Index: `wineventlog`

### Step 1 — Confirm the Alert

```spl
index=wineventlog earliest=-30m EventCode=4698
| where NOT match(lower(SubjectUserName), "system|local service|network service")
| eval task_lower=lower(TaskContent)
| eval risk=mvappend(
    if(match(task_lower,"powershell"),"PowerShell",null()),
    if(match(task_lower,"http"),"URL in task",null()),
    if(match(task_lower,"-enc"),"Encoded command",null()),
    if(match(task_lower,"appdata|\\temp\\"),"Suspicious path",null())
  )
| table _time, host, SubjectUserName, TaskName, risk, TaskContent
```

**Questions to answer:**
- [ ] What is the task name? Does it mimic a legitimate Windows task?
- [ ] What does the task execute?
- [ ] Who created it and from which IP?
- [ ] Is the executable or URL malicious?

### Step 2 — Enumerate All Scheduled Tasks on Host

Connect to Windows target and run:

```powershell
# List all non-Microsoft tasks
Get-ScheduledTask | Where-Object {
    $_.TaskPath -notlike "\Microsoft*"
} | Select TaskName, TaskPath, State, @{N='Command';E={$_.Actions.Execute}},
   @{N='Args';E={$_.Actions.Arguments}} | Format-Table -AutoSize

# Export full XML of suspicious task
Export-ScheduledTask -TaskName "<task_name>" | Out-File C:\Temp\task-backup.xml
```

### Step 3 — Decode Task Payload (if encoded)

If the task uses `-EncodedCommand`:

```powershell
$enc = "<base64_value_from_task_xml>"
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($enc))
```

### Step 4 — Check Task Trigger and Execution History

```powershell
# View task execution history
Get-ScheduledTaskInfo -TaskName "<task_name>"

# Check Windows Task Scheduler event log (EID 200 = task run)
Get-WinEvent -LogName "Microsoft-Windows-TaskScheduler/Operational" |
    Where-Object { $_.Message -like "*<task_name>*" } |
    Select TimeCreated, Message | Head 20
```

```spl
index=wineventlog source="WinEventLog:Microsoft-Windows-TaskScheduler/Operational"
  EventCode=200
| where TaskName="<task_name>"
| table _time, host, TaskName, SubjectUserName
```

### Step 5 — Contain

```powershell
# Disable the task immediately
Disable-ScheduledTask -TaskName "<task_name>"

# Or delete it
Unregister-ScheduledTask -TaskName "<task_name>" -Confirm:$false
```

### Step 6 — Hunt for Related Persistence

```powershell
# Registry run keys
$runKeys = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)
foreach ($key in $runKeys) {
    Write-Host "=== $key ===" -ForegroundColor Cyan
    Get-ItemProperty $key 2>$null
}

# Startup folders
Get-ChildItem "C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
Get-ChildItem "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"

# Services with suspicious names
Get-WmiObject Win32_Service |
    Where-Object { $_.StartMode -eq "Auto" -and $_.PathName -like "*Temp*" } |
    Select Name, PathName, StartName
```

### Step 7 — Document

| Field | Value |
|---|---|
| Incident ID | INC-YYYYMMDD-005 |
| Alert Name | New Scheduled Task — Persistence |
| MITRE Technique | T1053.005 |
| Task Name | `<fill in>` |
| Task Command | `<fill in>` |
| Risk Indicators | `<fill in>` |
| Creator Account | `<fill in>` |
| Decoded Payload | `<fill in>` |
| Action Taken | Task disabled / deleted |
| Analyst | Akam Dasi |

---

## Escalation Procedures

Escalate to senior analyst or incident commander if any of the following are true:

| Condition | Action |
|---|---|
| Successful login follows brute force | **Escalate immediately** — potential unauthorized access |
| C2 beacon detected AND data exfiltration indicators | **Escalate + isolate host** |
| New admin account created outside change window | **Escalate + disable account** |
| Multiple hosts showing same IOC | **Escalate** — possible lateral movement |
| Encoded payload decodes to download + execute | **Escalate** — active infection |

**Escalation Contact:**
- Email: markkingsgroup@gmail.com
- Organization: MarkKings Group LLC

---

## Splunk Search Cheat Sheet

```spl
| ===== QUICK TRIAGE SEARCHES =====

| SSH failures last hour
index=linux_logs earliest=-1h message="Failed password*"
| stats count by host

| Windows failed logons
index=wineventlog earliest=-1h EventCode=4625
| stats count by host, AccountName

| All Sysmon network activity
index=sysmon earliest=-1h EventCode=3
| table _time host SourceIp DestinationIp DestinationPort Image

| Sysmon process creation
index=sysmon earliest=-1h EventCode=1
| table _time host User Image CommandLine ParentImage

| Recent account/task changes
index=wineventlog earliest=-24h (EventCode=4720 OR EventCode=4698 OR EventCode=4732)
| table _time host EventCode SubjectUserName AccountName TaskName
```

---

*MarkKings Group LLC | By Akam Dasi | Capstone Project — Security Monitoring Dashboard*
