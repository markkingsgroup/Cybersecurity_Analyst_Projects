<#
.SYNOPSIS
    lotl-simulator.ps1 — Living-off-the-Land Attack Simulator
    Project 08: Threat Hunting Exercise
    MarkKings Group LLC | By Akam Dasi

.DESCRIPTION
    Safely simulates LotL (Living-off-the-Land) techniques in a
    lab environment to create forensic artifacts for threat hunting.

    IMPORTANT: All network operations use localhost only.
    No actual malware is created. All simulated artifacts are clearly labeled.

    Techniques simulated:
    - Certutil decode (base64 decoding — local file only)
    - WMI process creation
    - BITSAdmin local transfer
    - PowerShell encoded command execution (harmless payload)
    - Scheduled task creation (labeled as simulation)
    - Registry Run key (labeled as simulation)

.USAGE
    Run as Administrator in PowerShell:
    Set-ExecutionPolicy Bypass -Scope Process
    .\lotl-simulator.ps1

.NOTES
    For authorized lab use only — MarkKings Group LLC | By Akam Dasi
    All artifacts are labeled "SIMULATION" for easy identification and cleanup.
    Run Cleanup-Simulation function to remove all artifacts when done.
#>

#Requires -RunAsAdministrator

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

$SimDir = "C:\Windows\Temp\lotl-sim-$(Get-Date -Format 'yyyyMMdd')"
$LogFile = "$SimDir\simulation-log.txt"

New-Item -ItemType Directory -Path $SimDir -Force | Out-Null

function Write-SimLog {
    param([string]$Message, [string]$Color = "Green")
    $ts = Get-Date -Format "HH:mm:ss"
    $line = "[$ts] $Message"
    Write-Host "  $line" -ForegroundColor $Color
    Add-Content -Path $LogFile -Value $line
}

function Write-SimHeader {
    param([string]$Title)
    Write-Host "`n  [$($Title.ToUpper())]" -ForegroundColor Cyan
    Add-Content -Path $LogFile -Value "`n=== $Title ==="
}

# -------------------------------------------------------
# Banner
# -------------------------------------------------------
Write-Host ""
Write-Host "============================================================" -ForegroundColor Blue
Write-Host "  LotL Attack Simulator — MarkKings Group LLC" -ForegroundColor Blue
Write-Host "  By Akam Dasi | Project 08: Threat Hunting Exercise" -ForegroundColor Blue
Write-Host "============================================================" -ForegroundColor Blue
Write-Host ""
Write-Host "  [!] This script creates BENIGN simulated attack artifacts" -ForegroundColor Yellow
Write-Host "  [!] All artifacts are labeled SIMULATION for easy cleanup" -ForegroundColor Yellow
Write-Host "  [!] Run only in an isolated lab VM" -ForegroundColor Yellow
Write-Host ""
Write-Host "  Simulation directory: $SimDir" -ForegroundColor Gray
Write-Host "  Log file: $LogFile" -ForegroundColor Gray
Write-Host ""

$confirm = Read-Host "  Start simulation? (yes/no)"
if ($confirm -ne "yes") { exit }

# Initialize log
@"
============================================================
LotL Simulation Log
MarkKings Group LLC | By Akam Dasi
Project 08: Threat Hunting Exercise
Start Time: $(Get-Date)
============================================================
"@ | Set-Content $LogFile

# -------------------------------------------------------
# SIMULATION 1: PowerShell Encoded Command (T1059.001)
# -------------------------------------------------------
Write-SimHeader "SIMULATION 1: PowerShell Encoded Command (T1059.001)"
Write-SimLog "Executing benign payload with -EncodedCommand flag..." "Yellow"

$payload = "Write-Output 'SIMULATION: PowerShell encoded command executed by LotL simulator - MarkKings Group LLC'"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))

# This will show up in Sysmon Event ID 1 with -EncodedCommand
$job = Start-Job -ScriptBlock {
    param($enc)
    powershell.exe -NoProfile -NonInteractive -EncodedCommand $enc
} -ArgumentList $encoded

$result = Receive-Job -Job $job -Wait
Write-SimLog "Encoded PowerShell executed. Hunt artifact created." "Green"
Write-SimLog "Hunt Query: Search Sysmon EID 1 for powershell.exe with -EncodedCommand" "Cyan"

# -------------------------------------------------------
# SIMULATION 2: Certutil Base64 Decode (T1105)
# -------------------------------------------------------
Write-SimHeader "SIMULATION 2: Certutil Base64 Decode (T1105)"
Write-SimLog "Creating base64 file for certutil decode simulation..." "Yellow"

# Create a base64 encoded file (harmless text content)
$harmlessContent = "SIMULATION: This represents a decoded payload. Tool: certutil. MarkKings Group LLC Threat Hunt Lab."
$harmlessB64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($harmlessContent))
$b64File = "$SimDir\sim-payload.b64"
$decodedFile = "$SimDir\sim-payload-decoded.txt"
$harmlessB64 | Set-Content $b64File

# Run certutil decode (benign)
try {
    $certutilOutput = & certutil -decode $b64File $decodedFile 2>&1
    Write-SimLog "Certutil decode executed: $b64File -> $decodedFile" "Green"
    Write-SimLog "Hunt Query: Search Sysmon EID 1 for certutil.exe with -decode argument" "Cyan"
} catch {
    Write-SimLog "Certutil not available or failed: $($_.Exception.Message)" "Yellow"
}

# -------------------------------------------------------
# SIMULATION 3: WMI Process Spawn (T1047)
# -------------------------------------------------------
Write-SimHeader "SIMULATION 3: WMI Process Creation (T1047)"
Write-SimLog "Using WMI to spawn a process (harmless)..." "Yellow"

try {
    $wmiResult = Invoke-WmiMethod -Class Win32_Process -Name Create `
        -ArgumentList "cmd.exe /c echo SIMULATION-WMI-PROCESS-SPAWN > $SimDir\wmi-spawn.txt"
    
    if ($wmiResult.ReturnValue -eq 0) {
        Write-SimLog "WMI process spawned (PID: $($wmiResult.ProcessId)). Artifact: $SimDir\wmi-spawn.txt" "Green"
        Write-SimLog "Hunt Query: Search Sysmon EID 1 where ParentImage=WmiPrvSE.exe" "Cyan"
    }
} catch {
    Write-SimLog "WMI simulation failed: $($_.Exception.Message)" "Yellow"
}

# -------------------------------------------------------
# SIMULATION 4: BITSAdmin Transfer (T1197)
# -------------------------------------------------------
Write-SimHeader "SIMULATION 4: BITSAdmin Local Transfer (T1197)"
Write-SimLog "Creating BITS job for local file transfer simulation..." "Yellow"

$sourceFile = "$SimDir\bits-source.txt"
$destFile = "$SimDir\bits-destination.txt"
"SIMULATION: This is the source file for BITS transfer simulation" | Set-Content $sourceFile

try {
    # Create BITS job (transfers a local file — no internet required)
    $bitsJob = Start-BitsTransfer -Source $sourceFile -Destination $destFile `
        -DisplayName "SIMULATION-WindowsUpdateJob" -Description "LotL Lab Simulation" `
        -Asynchronous

    # Complete the job
    Complete-BitsTransfer -BitsJob $bitsJob
    Write-SimLog "BITS job created and completed. Check BITS logs for job 'SIMULATION-WindowsUpdateJob'" "Green"
    Write-SimLog "Hunt Query: Search for bitsadmin.exe or Start-BitsTransfer with unusual job names" "Cyan"
} catch {
    Write-SimLog "BITSAdmin simulation error: $($_.Exception.Message)" "Yellow"
}

# -------------------------------------------------------
# SIMULATION 5: Suspicious Scheduled Task (T1053.005)
# -------------------------------------------------------
Write-SimHeader "SIMULATION 5: Malicious-Looking Scheduled Task (T1053.005)"
Write-SimLog "Creating scheduled task that mimics an attacker persistence mechanism..." "Yellow"

$taskName = "SIMULATION-WindowsUpdateHelper"
try {
    # Remove if exists
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue

    $action = New-ScheduledTaskAction `
        -Execute "powershell.exe" `
        -Argument "-WindowStyle Hidden -NonInteractive -Command `"Write-Output 'SIMULATION TASK RAN - SAFE'`""
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -Hidden

    Register-ScheduledTask -TaskName $taskName `
        -Action $action -Trigger $trigger -Settings $settings `
        -RunLevel Highest -Force | Out-Null

    Write-SimLog "Scheduled task created: $taskName" "Green"
    Write-SimLog "This will generate Windows Event ID 4698 (Scheduled Task Created)" "Green"
    Write-SimLog "Hunt Query: index=wineventlog EventCode=4698 | search TaskName=SIMULATION*" "Cyan"
} catch {
    Write-SimLog "Scheduled task creation failed: $($_.Exception.Message)" "Yellow"
}

# -------------------------------------------------------
# SIMULATION 6: Registry Run Key (T1547.001)
# -------------------------------------------------------
Write-SimHeader "SIMULATION 6: Registry Persistence — Run Key (T1547.001)"
Write-SimLog "Adding labeled simulation entry to Registry Run key..." "Yellow"

$regPath = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
$regName = "SIMULATION-SecurityUpdateHelper"
$regValue = "C:\Windows\Temp\SIMULATION-NOT-REAL.exe"

try {
    New-ItemProperty -Path $regPath -Name $regName -Value $regValue `
        -PropertyType String -Force | Out-Null
    Write-SimLog "Registry Run key created: $regName = $regValue" "Green"
    Write-SimLog "This will appear in Sysmon Event ID 13 (Registry value set)" "Green"
    Write-SimLog "Hunt Query: index=sysmon EventCode=13 | search TargetObject=*Run* Details=*SIMULATION*" "Cyan"
} catch {
    Write-SimLog "Registry key creation failed: $($_.Exception.Message)" "Yellow"
}

# -------------------------------------------------------
# SIMULATION COMPLETE — Print cleanup instructions
# -------------------------------------------------------
Write-Host ""
Write-Host "============================================================" -ForegroundColor Blue
Write-Host "  SIMULATION COMPLETE" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Blue
Write-Host ""
Write-Host "  Artifacts created:" -ForegroundColor Yellow
Write-Host "    - PowerShell encoded command (Sysmon EID 1)" -ForegroundColor Gray
Write-Host "    - Certutil base64 decode (Sysmon EID 1)" -ForegroundColor Gray
Write-Host "    - WMI process spawn (Sysmon EID 1, ParentImage=WmiPrvSE)" -ForegroundColor Gray
Write-Host "    - BITS job (Windows EventLog)" -ForegroundColor Gray
Write-Host "    - Scheduled task: $taskName (Windows EID 4698)" -ForegroundColor Gray
Write-Host "    - Registry Run key: $regName (Sysmon EID 13)" -ForegroundColor Gray
Write-Host ""
Write-Host "  NOW: Hunt for these artifacts using:" -ForegroundColor Cyan
Write-Host "    1. OSQuery: queries/osquery-hunting.sql" -ForegroundColor Gray
Write-Host "    2. Splunk: queries/splunk-hunting.spl" -ForegroundColor Gray
Write-Host ""
Write-Host "  CLEANUP (run after completing the hunt):" -ForegroundColor Red
Write-Host "    Unregister-ScheduledTask -TaskName '$taskName' -Confirm:`$false" -ForegroundColor Gray
Write-Host "    Remove-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name '$regName'" -ForegroundColor Gray
Write-Host "    Remove-Item -Path '$SimDir' -Recurse -Force" -ForegroundColor Gray
Write-Host ""
Write-Host "  Simulation log: $LogFile" -ForegroundColor Gray
Write-Host ""
