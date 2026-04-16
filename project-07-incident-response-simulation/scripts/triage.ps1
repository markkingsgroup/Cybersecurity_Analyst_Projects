<#
.SYNOPSIS
    triage.ps1 — Windows Incident Response Triage Script
    Project 07: Incident Response Simulation
    MarkKings Group LLC | By Akam Dasi

.DESCRIPTION
    Collects forensic artifacts from a Windows system during
    incident response triage. Outputs all findings to a timestamped
    report folder for documentation and Splunk ingestion.

    Collected artifacts:
    - Running processes (with hashes)
    - Network connections (with process mapping)
    - Startup items (registry + scheduled tasks + services)
    - Logged-in users and recent sessions
    - Suspicious files in common malware locations
    - Active connections to external IPs

.USAGE
    Run as Administrator:
    .\triage.ps1

.NOTES
    For authorized lab use only — MarkKings Group LLC
#>

#Requires -RunAsAdministrator

# -------------------------------------------------------
# Configuration
# -------------------------------------------------------
$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$ReportDir = ".\ir-triage-$Timestamp"
$ReportFile = "$ReportDir\triage-report-$Timestamp.txt"
$CsvDir = "$ReportDir\csv"

New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
New-Item -ItemType Directory -Path $CsvDir -Force | Out-Null

# -------------------------------------------------------
# Helper functions
# -------------------------------------------------------
function Write-Section {
    param([string]$Title)
    $line = "=" * 60
    $output = "`n$line`n  $Title`n$line"
    Write-Host $output -ForegroundColor Blue
    Add-Content -Path $ReportFile -Value $output
}

function Write-Finding {
    param([string]$Message, [string]$Severity = "INFO")
    $color = switch ($Severity) {
        "CRITICAL" { "Red" }
        "HIGH"     { "Magenta" }
        "MEDIUM"   { "Yellow" }
        "LOW"      { "Cyan" }
        default    { "Green" }
    }
    $line = "[$Severity] $Message"
    Write-Host "  $line" -ForegroundColor $color
    Add-Content -Path $ReportFile -Value "  $line"
}

function Invoke-Collection {
    param([string]$Name, [scriptblock]$Command)
    Write-Host "  [*] Collecting: $Name..." -ForegroundColor Yellow
    $result = & $Command 2>&1
    Add-Content -Path $ReportFile -Value "`n--- $Name ---"
    $result | Out-String | Add-Content -Path $ReportFile
    return $result
}

# -------------------------------------------------------
# Report Header
# -------------------------------------------------------
$header = @"
============================================================
  INCIDENT RESPONSE TRIAGE REPORT
  MarkKings Group LLC | By Akam Dasi
  Project 07: Incident Response Simulation

  Collection Time: $(Get-Date)
  Hostname:        $env:COMPUTERNAME
  Analyst:         Akam Dasi
  Domain:          $env:USERDOMAIN
  OS Version:      $((Get-CimInstance Win32_OperatingSystem).Caption)
============================================================
"@
Write-Host $header -ForegroundColor Blue
Set-Content -Path $ReportFile -Value $header

# -------------------------------------------------------
# SECTION 1: SYSTEM INFORMATION
# -------------------------------------------------------
Write-Section "1. SYSTEM INFORMATION"

Invoke-Collection "OS and Hardware" {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    [PSCustomObject]@{
        OS           = $os.Caption
        Version      = $os.Version
        Architecture = $os.OSArchitecture
        LastBoot     = $os.LastBootUpTime
        TotalRAM_GB  = [math]::Round($cs.TotalPhysicalMemory/1GB, 2)
        Uptime       = (Get-Date) - $os.LastBootUpTime
    } | Format-List
}

# -------------------------------------------------------
# SECTION 2: CURRENTLY LOGGED-IN USERS
# -------------------------------------------------------
Write-Section "2. USER SESSIONS"

Invoke-Collection "Currently Logged-In Users" { query user 2>&1 }
Invoke-Collection "Local User Accounts" {
    Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, SID | Format-Table -AutoSize
}
Invoke-Collection "Local Administrators Group" {
    Get-LocalGroupMember -Group "Administrators" | Select-Object Name, ObjectClass | Format-Table
}

# -------------------------------------------------------
# SECTION 3: NETWORK CONNECTIONS
# -------------------------------------------------------
Write-Section "3. NETWORK CONNECTIONS"

$connections = Get-NetTCPConnection | Where-Object {$_.State -ne "Closed"}
$connections | Export-Csv "$CsvDir\network-connections.csv" -NoTypeInformation

$externalConnections = $connections | Where-Object {
    $_.RemoteAddress -notmatch "^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|::1|0\.0\.0\.0)"
} | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess

Invoke-Collection "All TCP Connections (Established)" {
    $connections | Where-Object {$_.State -eq "Established"} |
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, @{
        N='Process'; E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}
    } | Format-Table -AutoSize
}

if ($externalConnections.Count -gt 0) {
    Write-Finding "EXTERNAL TCP connections detected: $($externalConnections.Count) connection(s)" "HIGH"
    $externalConnections | ForEach-Object {
        Write-Finding "  External: $($_.RemoteAddress):$($_.RemotePort) via PID $($_.OwningProcess)" "HIGH"
    }
    $externalConnections | Export-Csv "$CsvDir\external-connections.csv" -NoTypeInformation
} else {
    Write-Finding "No external (non-RFC1918) connections detected at time of triage" "INFO"
}

# -------------------------------------------------------
# SECTION 4: RUNNING PROCESSES
# -------------------------------------------------------
Write-Section "4. RUNNING PROCESSES"

$processes = Get-Process | Select-Object Name, Id, CPU, WorkingSet, Path,
    @{N='Company'; E={$_.Company}},
    @{N='Description'; E={$_.Description}},
    @{N='StartTime'; E={try{$_.StartTime}catch{"N/A"}}}

$processes | Export-Csv "$CsvDir\processes.csv" -NoTypeInformation

Invoke-Collection "Top 30 Processes by CPU" {
    $processes | Sort-Object CPU -Descending | Select-Object -First 30 |
    Format-Table Name, Id, CPU, @{N='RAM_MB';E={[math]::Round($_.WorkingSet/1MB,1)}}, Path -AutoSize
}

# Flag processes from suspicious locations
$suspiciousPaths = $processes | Where-Object {
    $_.Path -match "Temp|AppData|Downloads|Recycle" -or
    ($_.Name -match "svchost|lsass|csrss|wininit" -and $_.Path -notmatch "System32")
}
if ($suspiciousPaths.Count -gt 0) {
    Write-Finding "SUSPICIOUS process locations detected:" "CRITICAL"
    $suspiciousPaths | ForEach-Object {
        Write-Finding "  $($_.Name) [PID:$($_.Id)] at $($_.Path)" "CRITICAL"
    }
}

# -------------------------------------------------------
# SECTION 5: STARTUP PERSISTENCE LOCATIONS
# -------------------------------------------------------
Write-Section "5. PERSISTENCE MECHANISMS"

# Registry Run keys
Invoke-Collection "Registry Run Keys (HKLM)" {
    Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue |
    Select-Object * -ExcludeProperty PSPath, PSParentPath, PSChildName, PSDrive, PSProvider | Format-List
}

Invoke-Collection "Registry Run Keys (HKCU)" {
    Get-ItemProperty -Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue |
    Select-Object * -ExcludeProperty PSPath, PSParentPath, PSChildName, PSDrive, PSProvider | Format-List
}

Invoke-Collection "Registry RunOnce (HKLM)" {
    Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" -ErrorAction SilentlyContinue |
    Format-List
}

# Scheduled Tasks
$tasks = Get-ScheduledTask | Where-Object {$_.State -ne "Disabled"} |
    Select-Object TaskName, TaskPath, State,
    @{N='Actions'; E={($_.Actions | ForEach-Object {"$($_.Execute) $($_.Arguments)"}) -join "; "}},
    @{N='RunAsUser'; E={$_.Principal.UserId}}

$tasks | Export-Csv "$CsvDir\scheduled-tasks.csv" -NoTypeInformation
Invoke-Collection "Scheduled Tasks (Non-Disabled)" {
    $tasks | Where-Object {$_.TaskPath -notlike "\Microsoft\*"} | Format-Table -AutoSize
}

# Suspicious tasks
$suspTasks = $tasks | Where-Object {
    $_.Actions -match "Temp|AppData|Downloads|powershell.*-enc|cmd.*hidden|mshta|wscript|cscript"
}
if ($suspTasks.Count -gt 0) {
    Write-Finding "SUSPICIOUS scheduled tasks detected:" "CRITICAL"
    $suspTasks | ForEach-Object { Write-Finding "  $($_.TaskName): $($_.Actions)" "CRITICAL" }
    $suspTasks | Export-Csv "$CsvDir\suspicious-scheduled-tasks.csv" -NoTypeInformation
}

# Services
$services = Get-Service | Where-Object {$_.Status -eq "Running"} |
    Select-Object Name, DisplayName, Status, StartType,
    @{N='BinaryPath'; E={(Get-CimInstance Win32_Service -Filter "Name='$($_.Name)'" -ErrorAction SilentlyContinue).PathName}}

$services | Export-Csv "$CsvDir\running-services.csv" -NoTypeInformation
Invoke-Collection "Running Services" {
    $services | Format-Table Name, DisplayName, Status, StartType -AutoSize
}

# -------------------------------------------------------
# SECTION 6: RECENTLY MODIFIED FILES
# -------------------------------------------------------
Write-Section "6. RECENTLY MODIFIED FILES"

$suspiciousLocations = @(
    "$env:TEMP",
    "$env:SystemRoot\Temp",
    "$env:APPDATA",
    "$env:LOCALAPPDATA\Temp",
    "C:\Users\Public"
)

foreach ($loc in $suspiciousLocations) {
    if (Test-Path $loc) {
        $recentFiles = Get-ChildItem -Path $loc -Recurse -ErrorAction SilentlyContinue |
            Where-Object {$_.LastWriteTime -gt (Get-Date).AddDays(-7) -and !$_.PSIsContainer} |
            Select-Object FullName, LastWriteTime, Length |
            Sort-Object LastWriteTime -Descending
        if ($recentFiles.Count -gt 0) {
            Invoke-Collection "Recent Files in $loc" { $recentFiles | Format-Table -AutoSize }
        }
    }
}

# -------------------------------------------------------
# SECTION 7: WINDOWS EVENT LOG SUMMARY
# -------------------------------------------------------
Write-Section "7. EVENT LOG SUMMARY (Last 24 Hours)"

$since = (Get-Date).AddDays(-1)

Invoke-Collection "Recent Security Event Count by EventID" {
    Get-WinEvent -LogName Security -MaxEvents 5000 -ErrorAction SilentlyContinue |
    Where-Object {$_.TimeCreated -gt $since} |
    Group-Object Id | Sort-Object Count -Descending | Select-Object -First 20 |
    Format-Table Count, Name -AutoSize
}

# -------------------------------------------------------
# FINAL SUMMARY
# -------------------------------------------------------
Write-Section "TRIAGE SUMMARY"

$summary = @"
  Report Files Generated:
  - Triage Report:         $ReportFile
  - Network Connections:   $CsvDir\network-connections.csv
  - External Connections:  $CsvDir\external-connections.csv
  - Processes:             $CsvDir\processes.csv
  - Scheduled Tasks:       $CsvDir\scheduled-tasks.csv
  - Running Services:      $CsvDir\running-services.csv

  NEXT STEPS:
  1. Run event-log-queries.ps1 to extract key security events
  2. Forward CSV files to Splunk for analysis
  3. Review suspicious indicators flagged above [CRITICAL] and [HIGH]
  4. Document findings in solutions/nist-ir-report-template.md
  5. Build attacker timeline in solutions/attacker-timeline-template.md

  MarkKings Group LLC | By Akam Dasi
"@

Add-Content -Path $ReportFile -Value $summary
Write-Host $summary -ForegroundColor Green
