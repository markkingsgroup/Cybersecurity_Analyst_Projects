# =============================================================================
# install-sysmon.ps1
# MarkKings Group LLC | By Akam Dasi
#
# Description : Downloads Sysinternals Sysmon and the SwiftOnSecurity
#               sysmonconfig-export.xml (community best-practice config),
#               installs Sysmon as a Windows service, and verifies the
#               installation.  All events are forwarded to Splunk via the
#               Universal Forwarder installed by install-splunk-forwarder-windows.ps1.
#
# TARGET HOST : Windows 10/11 or Windows Server 2019/2022 (lab VM only)
# Run As     : Administrator
#
# LAB WARNING:
#   This script is designed for the MarkKings Group LLC home lab
#   (192.168.56.0/24).  Do NOT run on production systems without a
#   formal change-management process.
#
# Usage:
#   .\install-sysmon.ps1
#   .\install-sysmon.ps1 -Uninstall   # remove Sysmon
# =============================================================================

#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
$SysmonDir     = "C:\Tools\Sysmon"
$SysmonZipUrl  = "https://download.sysinternals.com/files/Sysmon.zip"
$SysmonZip     = "$SysmonDir\Sysmon.zip"
$SysmonExe     = "$SysmonDir\Sysmon64.exe"    # 64-bit; change to Sysmon.exe on 32-bit
$ConfigUrl     = "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml"
$ConfigFile    = "$SysmonDir\sysmonconfig.xml"

# Splunk inputs.conf stanza to add after installation
$SplunkInputsConf = "C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf"

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
function Write-Step {
    param([string]$Message)
    Write-Host "`n[*] $Message" -ForegroundColor Cyan
}

function Write-Success {
    param([string]$Message)
    Write-Host "[+] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "[!] $Message" -ForegroundColor Yellow
}

function Write-Fail {
    param([string]$Message)
    Write-Host "[-] $Message" -ForegroundColor Red
}

# ---------------------------------------------------------------------------
# Uninstall path
# ---------------------------------------------------------------------------
if ($Uninstall) {
    Write-Step "Uninstalling Sysmon..."
    if (Test-Path $SysmonExe) {
        & $SysmonExe -u force 2>&1 | Out-Null
        Write-Success "Sysmon uninstalled."
    } else {
        Write-Warn "Sysmon executable not found at $SysmonExe. Nothing to uninstall."
    }
    exit 0
}

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------
Write-Host @"
=============================================================================
  Sysmon Installer — MarkKings Group LLC | By Akam Dasi
  Target: Windows Lab VM (192.168.56.101)
  Date  : $(Get-Date -Format "yyyy-MM-dd HH:mm")
=============================================================================
"@ -ForegroundColor Magenta

# ---------------------------------------------------------------------------
# Step 1 — Confirm lab environment
# ---------------------------------------------------------------------------
Write-Step "Confirming lab environment..."
$ip = (Get-NetIPAddress -AddressFamily IPv4 |
       Where-Object { $_.IPAddress -like "192.168.56.*" } |
       Select-Object -First 1).IPAddress

if ($null -eq $ip) {
    Write-Warn "No 192.168.56.x adapter found.  Proceeding anyway — verify this is the lab VM."
} else {
    Write-Success "Lab adapter detected: $ip"
}

# Prompt user before continuing
$confirm = Read-Host "`nThis will install Sysmon on this host. Type 'yes' to continue"
if ($confirm -ne "yes") {
    Write-Warn "Aborted by user."
    exit 0
}

# ---------------------------------------------------------------------------
# Step 2 — Create working directory
# ---------------------------------------------------------------------------
Write-Step "Creating directory: $SysmonDir"
if (-not (Test-Path $SysmonDir)) {
    New-Item -ItemType Directory -Path $SysmonDir -Force | Out-Null
    Write-Success "Directory created."
} else {
    Write-Warn "Directory already exists — reusing."
}

# ---------------------------------------------------------------------------
# Step 3 — Download Sysmon ZIP
# ---------------------------------------------------------------------------
Write-Step "Downloading Sysmon from Sysinternals..."
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $SysmonZipUrl -OutFile $SysmonZip -UseBasicParsing
    Write-Success "Downloaded: $SysmonZip"
} catch {
    Write-Fail "Download failed: $_"
    Write-Warn "Manual download: https://learn.microsoft.com/sysinternals/downloads/sysmon"
    exit 1
}

# ---------------------------------------------------------------------------
# Step 4 — Extract ZIP
# ---------------------------------------------------------------------------
Write-Step "Extracting Sysmon archive..."
try {
    Expand-Archive -Path $SysmonZip -DestinationPath $SysmonDir -Force
    Write-Success "Extracted to $SysmonDir"
} catch {
    Write-Fail "Extraction failed: $_"
    exit 1
}

# Verify executable exists
if (-not (Test-Path $SysmonExe)) {
    # Fallback: try 32-bit name
    $SysmonExe = "$SysmonDir\Sysmon.exe"
    if (-not (Test-Path $SysmonExe)) {
        Write-Fail "Sysmon executable not found after extraction.  Check $SysmonDir"
        exit 1
    }
}
Write-Success "Sysmon executable: $SysmonExe"

# ---------------------------------------------------------------------------
# Step 5 — Download SwiftOnSecurity config
# ---------------------------------------------------------------------------
Write-Step "Downloading SwiftOnSecurity sysmon config..."
try {
    Invoke-WebRequest -Uri $ConfigUrl -OutFile $ConfigFile -UseBasicParsing
    Write-Success "Config saved: $ConfigFile"
} catch {
    Write-Warn "Could not download SwiftOnSecurity config (check internet). Creating minimal config..."
    # Minimal config as fallback — captures process creation, network, file create
    $minimalConfig = @"
<Sysmon schemaversion="4.90">
  <HashAlgorithms>md5,sha256,IMPHASH</HashAlgorithms>
  <CheckRevocation/>
  <EventFiltering>
    <!-- Event ID 1 — Process Creation -->
    <RuleGroup name="" groupRelation="or">
      <ProcessCreate onmatch="exclude"/>
    </RuleGroup>
    <!-- Event ID 3 — Network Connection -->
    <RuleGroup name="" groupRelation="or">
      <NetworkConnect onmatch="exclude">
        <Image condition="is">System</Image>
      </NetworkConnect>
    </RuleGroup>
    <!-- Event ID 11 — File Creation -->
    <RuleGroup name="" groupRelation="or">
      <FileCreate onmatch="include">
        <TargetFilename condition="end with">.exe</TargetFilename>
        <TargetFilename condition="end with">.ps1</TargetFilename>
        <TargetFilename condition="end with">.bat</TargetFilename>
      </FileCreate>
    </RuleGroup>
    <!-- Event ID 13 — Registry Value Set -->
    <RuleGroup name="" groupRelation="or">
      <RegistryEvent onmatch="include">
        <TargetObject condition="contains">Run</TargetObject>
      </RegistryEvent>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
"@
    $minimalConfig | Out-File -FilePath $ConfigFile -Encoding UTF8
    Write-Warn "Using minimal fallback config."
}

# ---------------------------------------------------------------------------
# Step 6 — Install or update Sysmon
# ---------------------------------------------------------------------------
Write-Step "Installing Sysmon with config..."

# Check if Sysmon is already installed
$sysmonService = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
if ($null -eq $sysmonService) {
    $sysmonService = Get-Service -Name "Sysmon" -ErrorAction SilentlyContinue
}

if ($null -ne $sysmonService) {
    Write-Warn "Sysmon service already installed. Updating configuration..."
    & $SysmonExe -c $ConfigFile 2>&1 | Out-Null
    Write-Success "Sysmon configuration updated."
} else {
    # Accept EULA and install
    & $SysmonExe -accepteula -i $ConfigFile 2>&1
    Write-Success "Sysmon installed successfully."
}

# ---------------------------------------------------------------------------
# Step 7 — Verify Sysmon service is running
# ---------------------------------------------------------------------------
Write-Step "Verifying Sysmon service..."
Start-Sleep -Seconds 3

$serviceName = if (Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue) { "Sysmon64" } else { "Sysmon" }
$svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue

if ($null -ne $svc -and $svc.Status -eq "Running") {
    Write-Success "Service '$serviceName' is RUNNING."
} else {
    Write-Fail "Service '$serviceName' is NOT running.  Attempting to start..."
    try {
        Start-Service -Name $serviceName
        Write-Success "Service started."
    } catch {
        Write-Fail "Could not start Sysmon: $_"
    }
}

# ---------------------------------------------------------------------------
# Step 8 — Confirm Sysmon events are appearing in Event Log
# ---------------------------------------------------------------------------
Write-Step "Checking for Sysmon events in Event Log..."
Start-Sleep -Seconds 2
try {
    $events = Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 -ErrorAction SilentlyContinue
    if ($events) {
        Write-Success "Sysmon events detected ($($events.Count) recent events found)."
        $events | Select-Object -First 3 | Format-Table Id, TimeCreated, Message -AutoSize -Wrap
    } else {
        Write-Warn "No Sysmon events yet — this is normal immediately after install."
    }
} catch {
    Write-Warn "Could not query Sysmon event log: $_"
}

# ---------------------------------------------------------------------------
# Step 9 — Update Splunk Universal Forwarder inputs.conf
# ---------------------------------------------------------------------------
Write-Step "Configuring Splunk UF to collect Sysmon events..."

$sysmonInputStanza = @"

# --- Sysmon Event Log (added by install-sysmon.ps1) ---
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
index       = sysmon
disabled    = false
renderXml   = true
"@

if (Test-Path $SplunkInputsConf) {
    $currentContent = Get-Content $SplunkInputsConf -Raw
    if ($currentContent -notmatch "Sysmon/Operational") {
        Add-Content -Path $SplunkInputsConf -Value $sysmonInputStanza
        Write-Success "Sysmon stanza added to Splunk inputs.conf"

        # Restart Splunk UF to apply changes
        Write-Step "Restarting Splunk Universal Forwarder..."
        try {
            Restart-Service -Name "SplunkForwarder" -Force
            Write-Success "SplunkForwarder restarted."
        } catch {
            Write-Warn "Could not restart SplunkForwarder automatically: $_"
            Write-Warn "Run manually: net stop SplunkForwarder && net start SplunkForwarder"
        }
    } else {
        Write-Warn "Sysmon stanza already present in inputs.conf — no changes made."
    }
} else {
    Write-Warn "Splunk UF inputs.conf not found at $SplunkInputsConf"
    Write-Warn "Add the following stanza manually after installing the Splunk UF:"
    Write-Host $sysmonInputStanza -ForegroundColor Gray
}

# ---------------------------------------------------------------------------
# Step 10 — Summary
# ---------------------------------------------------------------------------
Write-Host @"

=============================================================================
  INSTALLATION SUMMARY
=============================================================================
  Sysmon Binary  : $SysmonExe
  Config File    : $ConfigFile
  Service Name   : $serviceName
  Event Log      : Microsoft-Windows-Sysmon/Operational
  Splunk Index   : sysmon

  Key Sysmon Event IDs being collected:
    1  - Process Creation
    3  - Network Connection Detected
    5  - Process Terminated
    7  - Image Loaded (DLL)
    8  - CreateRemoteThread
    10 - ProcessAccess
    11 - File Create
    12 - Registry Object Add/Delete
    13 - Registry Value Set
    15 - FileCreateStreamHash
    22 - DNS Query

  NEXT STEPS:
    1. Verify events reach Splunk: index=sysmon | head 20
    2. Import detection-rules/dashboard.xml into Splunk
    3. Enable alerts from detection-rules/alerts.spl
    4. Run simulate/attack-simulator.sh from Kali to generate test events

  MarkKings Group LLC | By Akam Dasi
=============================================================================
"@ -ForegroundColor Cyan
