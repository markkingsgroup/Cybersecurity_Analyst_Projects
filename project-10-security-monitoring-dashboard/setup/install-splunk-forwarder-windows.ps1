<#
.SYNOPSIS
    install-splunk-forwarder-windows.ps1
    Project 10: Security Monitoring Dashboard (Capstone)
    MarkKings Group LLC | By Akam Dasi

.DESCRIPTION
    Automates Splunk Universal Forwarder installation on Windows,
    configures it to forward Windows Event Logs and Sysmon logs
    to a Splunk indexer.

.USAGE
    Run as Administrator:
    .\install-splunk-forwarder-windows.ps1

.NOTES
    - Requires internet access for download (or place installer in same directory)
    - Adjust SPLUNK_SERVER to your Splunk indexer IP
    - For authorized lab use only — MarkKings Group LLC
#>

#Requires -RunAsAdministrator

# -------------------------------------------------------
# Configuration — Edit These
# -------------------------------------------------------
$SPLUNK_SERVER     = "192.168.56.1"   # Your Splunk server IP
$SPLUNK_PORT       = "9997"           # Splunk receiving port (default)
$SPLUNK_INDEX_WIN  = "wineventlog"    # Index for Windows Event Logs
$SPLUNK_INDEX_SYS  = "sysmon"        # Index for Sysmon logs
$UF_ADMIN_PASS     = "MarkKings2024!" # UF admin password (change this)
$UF_VERSION        = "9.2.0"
$UF_INSTALLER      = "splunkforwarder-$UF_VERSION-x64-release.msi"
$UF_DOWNLOAD_URL   = "https://download.splunk.com/products/universalforwarder/releases/$UF_VERSION/windows/$UF_INSTALLER"
$UF_INSTALL_DIR    = "C:\Program Files\SplunkUniversalForwarder"

Write-Host ""
Write-Host "============================================================" -ForegroundColor Blue
Write-Host "  Splunk Universal Forwarder Setup — Windows" -ForegroundColor Blue
Write-Host "  MarkKings Group LLC | By Akam Dasi" -ForegroundColor Blue
Write-Host "  Project 10: Security Monitoring Dashboard" -ForegroundColor Blue
Write-Host "============================================================" -ForegroundColor Blue
Write-Host ""
Write-Host "  Splunk Server:   $SPLUNK_SERVER`:$SPLUNK_PORT" -ForegroundColor Yellow
Write-Host "  Windows Index:   $SPLUNK_INDEX_WIN" -ForegroundColor Yellow
Write-Host "  Sysmon Index:    $SPLUNK_INDEX_SYS" -ForegroundColor Yellow
Write-Host ""

# -------------------------------------------------------
# 1. Download Splunk UF installer if not present
# -------------------------------------------------------
$InstallerPath = "$env:TEMP\$UF_INSTALLER"

if (-not (Test-Path $InstallerPath)) {
    Write-Host "[*] Downloading Splunk Universal Forwarder $UF_VERSION..." -ForegroundColor Yellow
    Write-Host "    From: $UF_DOWNLOAD_URL"
    Write-Host "    Note: If download fails, download manually from splunk.com and place as:"
    Write-Host "    $InstallerPath"
    
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $UF_DOWNLOAD_URL -OutFile $InstallerPath -UseBasicParsing
        Write-Host "  [OK] Download complete." -ForegroundColor Green
    } catch {
        Write-Host "  [ERROR] Download failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "  Please download manually from https://www.splunk.com/en_us/download/universal-forwarder.html" -ForegroundColor Yellow
        exit 1
    }
} else {
    Write-Host "[OK] Installer found: $InstallerPath" -ForegroundColor Green
}

# -------------------------------------------------------
# 2. Install Splunk Universal Forwarder
# -------------------------------------------------------
Write-Host ""
Write-Host "[*] Installing Splunk Universal Forwarder..." -ForegroundColor Yellow

$msiArgs = @(
    "/i", $InstallerPath,
    "RECEIVING_INDEXER=`"$SPLUNK_SERVER`:$SPLUNK_PORT`"",
    "WINEVENTLOG_SEC_ENABLE=1",
    "WINEVENTLOG_SYS_ENABLE=1",
    "WINEVENTLOG_APP_ENABLE=1",
    "AGREETOLICENSE=Yes",
    "LAUNCHSPLUNK=1",
    "SERVICESTARTTYPE=auto",
    "SPLUNKPASSWORD=$UF_ADMIN_PASS",
    "/quiet",
    "/norestart"
)

$process = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
if ($process.ExitCode -eq 0) {
    Write-Host "  [OK] Splunk UF installed successfully." -ForegroundColor Green
} else {
    Write-Host "  [ERROR] Installation failed with exit code: $($process.ExitCode)" -ForegroundColor Red
    Write-Host "  Check Windows Event Log > Application for MSI error details." -ForegroundColor Yellow
}

# Wait for installation to complete
Start-Sleep -Seconds 5

# -------------------------------------------------------
# 3. Configure inputs.conf for log forwarding
# -------------------------------------------------------
$InputsConf = "$UF_INSTALL_DIR\etc\system\local\inputs.conf"
Write-Host ""
Write-Host "[*] Configuring log inputs..." -ForegroundColor Yellow

$inputsContent = @"
# inputs.conf — Splunk Universal Forwarder
# MarkKings Group LLC | By Akam Dasi
# Project 10: Security Monitoring Dashboard

# ---- Windows Security Event Log ----
[WinEventLog://Security]
checkpointInterval = 5
current_only = 0
disabled = 0
index = $SPLUNK_INDEX_WIN
renderXml = false

# ---- Windows System Event Log ----
[WinEventLog://System]
checkpointInterval = 5
current_only = 0
disabled = 0
index = $SPLUNK_INDEX_WIN
renderXml = false

# ---- Windows Application Event Log ----
[WinEventLog://Application]
checkpointInterval = 5
current_only = 0
disabled = 0
index = $SPLUNK_INDEX_WIN
renderXml = false

# ---- Sysmon Operational Log ----
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
checkpointInterval = 5
current_only = 0
disabled = 0
index = $SPLUNK_INDEX_SYS
renderXml = false
sourcetype = XmlWinEventLog:Microsoft-Windows-Sysmon/Operational

# ---- PowerShell Script Block Logging ----
[WinEventLog://Microsoft-Windows-PowerShell/Operational]
checkpointInterval = 5
disabled = 0
index = $SPLUNK_INDEX_WIN
renderXml = false
"@

Set-Content -Path $InputsConf -Value $inputsContent -Force
Write-Host "  [OK] inputs.conf configured: $InputsConf" -ForegroundColor Green

# -------------------------------------------------------
# 4. Configure outputs.conf (where to send logs)
# -------------------------------------------------------
$OutputsConf = "$UF_INSTALL_DIR\etc\system\local\outputs.conf"

$outputsContent = @"
# outputs.conf — Splunk Universal Forwarder
# MarkKings Group LLC | By Akam Dasi

[tcpout]
defaultGroup = splunk-indexer
disabled = false

[tcpout:splunk-indexer]
server = $SPLUNK_SERVER`:$SPLUNK_PORT

[tcpout-server://$SPLUNK_SERVER`:$SPLUNK_PORT]
"@

Set-Content -Path $OutputsConf -Value $outputsContent -Force
Write-Host "  [OK] outputs.conf configured: $OutputsConf" -ForegroundColor Green

# -------------------------------------------------------
# 5. Restart Splunk UF service
# -------------------------------------------------------
Write-Host ""
Write-Host "[*] Restarting Splunk Universal Forwarder service..." -ForegroundColor Yellow
& "$UF_INSTALL_DIR\bin\splunk.exe" restart 2>&1 | Out-Null
Start-Sleep -Seconds 5

$svc = Get-Service -Name "SplunkForwarder" -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq "Running") {
    Write-Host "  [OK] SplunkForwarder service is running." -ForegroundColor Green
} else {
    Write-Host "  [WARN] SplunkForwarder service may not be running. Check Services." -ForegroundColor Yellow
}

# -------------------------------------------------------
# 6. Final verification
# -------------------------------------------------------
Write-Host ""
Write-Host "============================================================" -ForegroundColor Blue
Write-Host "  SETUP COMPLETE" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Blue
Write-Host ""
Write-Host "  Next Steps:" -ForegroundColor Yellow
Write-Host "  1. Run install-sysmon.ps1 to install Sysmon" -ForegroundColor Gray
Write-Host "  2. In Splunk: Settings > Indexes — create '$SPLUNK_INDEX_WIN' and '$SPLUNK_INDEX_SYS'" -ForegroundColor Gray
Write-Host "  3. In Splunk: Settings > Forwarding and Receiving > Configure Receiving — enable port $SPLUNK_PORT" -ForegroundColor Gray
Write-Host "  4. Verify data flow: index=$SPLUNK_INDEX_WIN | head 10" -ForegroundColor Gray
Write-Host ""
Write-Host "  Log file: $UF_INSTALL_DIR\var\log\splunk\splunkd.log" -ForegroundColor Gray
Write-Host ""
Write-Host "  MarkKings Group LLC | By Akam Dasi" -ForegroundColor Blue
Write-Host ""
