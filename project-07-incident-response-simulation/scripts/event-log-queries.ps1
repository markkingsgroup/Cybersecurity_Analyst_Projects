<#
.SYNOPSIS
    event-log-queries.ps1 — Windows Event Log Query and Export
    Project 07: Incident Response Simulation
    MarkKings Group LLC | By Akam Dasi

.DESCRIPTION
    Queries the Windows Security and System Event Logs for key
    incident response events. Exports findings to CSV for
    Splunk ingestion or manual analysis.

    Key Event IDs targeted:
    - 4624: Successful logon
    - 4625: Failed logon
    - 4672: Special privileges assigned (admin logon)
    - 4698: Scheduled task created
    - 4720: User account created
    - 4732: User added to security group
    - 7045: New service installed

.USAGE
    Run as Administrator:
    .\event-log-queries.ps1 [-DaysBack <n>] [-OutputDir <path>]

.PARAMETER DaysBack
    Number of days to look back (default: 7)

.PARAMETER OutputDir
    Output directory for CSV files (default: ./event-log-export-TIMESTAMP)
#>

#Requires -RunAsAdministrator
param(
    [int]$DaysBack = 7,
    [string]$OutputDir = ""
)

# -------------------------------------------------------
# Configuration
# -------------------------------------------------------
$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
if (-not $OutputDir) { $OutputDir = ".\event-log-export-$Timestamp" }
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$StartTime = (Get-Date).AddDays(-$DaysBack)
$EndTime = Get-Date

Write-Host ""
Write-Host "============================================================" -ForegroundColor Blue
Write-Host "  Windows Event Log Query — MarkKings Group LLC" -ForegroundColor Blue
Write-Host "  By Akam Dasi | Project 07: Incident Response" -ForegroundColor Blue
Write-Host "============================================================" -ForegroundColor Blue
Write-Host "  Time Range: $StartTime to $EndTime" -ForegroundColor Yellow
Write-Host "  Output Dir: $OutputDir" -ForegroundColor Yellow
Write-Host ""

# -------------------------------------------------------
# Helper function
# -------------------------------------------------------
function Export-EventQuery {
    param(
        [string]$Name,
        [string]$LogName,
        [int[]]$EventIds,
        [scriptblock]$ExtractFields
    )
    Write-Host "  [*] Querying Event ID(s) $($EventIds -join ',') from $LogName..." -ForegroundColor Yellow

    try {
        $filterHash = @{
            LogName      = $LogName
            Id           = $EventIds
            StartTime    = $StartTime
            EndTime      = $EndTime
        }

        $events = Get-WinEvent -FilterHashtable $filterHash -ErrorAction SilentlyContinue

        if ($null -eq $events -or $events.Count -eq 0) {
            Write-Host "    No events found for $Name" -ForegroundColor Gray
            return @()
        }

        Write-Host "    Found $($events.Count) events" -ForegroundColor Green

        $results = $events | ForEach-Object {
            $ev = $_
            $props = @{
                TimeCreated  = $ev.TimeCreated
                EventId      = $ev.Id
                LogName      = $ev.LogName
                Computer     = $ev.MachineName
                Level        = $ev.LevelDisplayName
                Message      = $ev.Message -replace "`n", " | " -replace "`r", ""
            }
            # Extract additional fields from message
            if ($ExtractFields) {
                $extra = & $ExtractFields $ev.Message
                $props += $extra
            }
            [PSCustomObject]$props
        }

        $csvPath = "$OutputDir\$Name.csv"
        $results | Export-Csv $csvPath -NoTypeInformation
        Write-Host "    Saved: $csvPath" -ForegroundColor Green
        return $results

    } catch {
        Write-Host "    Error querying $LogName`: $($_.Exception.Message)" -ForegroundColor Red
        return @()
    }
}

# -------------------------------------------------------
# EVENT ID 4624 — Successful Logon
# -------------------------------------------------------
Write-Host ""
Write-Host "  [EVENT 4624] Successful Logon" -ForegroundColor Cyan

$logons4624 = Export-EventQuery -Name "4624-successful-logons" -LogName "Security" -EventIds @(4624) -ExtractFields {
    param($msg)
    @{
        Account_Name    = if ($msg -match "Account Name:\s+(\S+)") { $Matches[1] } else { "" }
        Account_Domain  = if ($msg -match "Account Domain:\s+(\S+)") { $Matches[1] } else { "" }
        Logon_Type      = if ($msg -match "Logon Type:\s+(\d+)") { $Matches[1] } else { "" }
        Source_IP       = if ($msg -match "Source Network Address:\s+(\S+)") { $Matches[1] } else { "" }
        Source_Port     = if ($msg -match "Source Port:\s+(\d+)") { $Matches[1] } else { "" }
        Process_Name    = if ($msg -match "Process Name:\s+(.+?)\n") { $Matches[1].Trim() } else { "" }
    }
}

# Logon Type reference
@"
  Logon Type Reference:
    2  = Interactive (console login)
    3  = Network (file shares, etc.)
    4  = Batch (scheduled tasks)
    5  = Service
    7  = Unlock (screen saver)
    8  = NetworkCleartext (IIS basic auth, PowerShell)
    9  = NewCredentials (runas /netonly)
    10 = RemoteInteractive (RDP)
    11 = CachedInteractive
"@ | Write-Host -ForegroundColor Gray

# -------------------------------------------------------
# EVENT ID 4625 — Failed Logon (Brute Force)
# -------------------------------------------------------
Write-Host ""
Write-Host "  [EVENT 4625] Failed Logon" -ForegroundColor Cyan

$logons4625 = Export-EventQuery -Name "4625-failed-logons" -LogName "Security" -EventIds @(4625) -ExtractFields {
    param($msg)
    @{
        Account_Name    = if ($msg -match "Account Name:\s+(\S+)") { $Matches[1] } else { "" }
        Account_Domain  = if ($msg -match "Account Domain:\s+(\S+)") { $Matches[1] } else { "" }
        Failure_Reason  = if ($msg -match "Failure Reason:\s+(.+?)\n") { $Matches[1].Trim() } else { "" }
        Source_IP       = if ($msg -match "Source Network Address:\s+(\S+)") { $Matches[1] } else { "" }
    }
}

if ($logons4625.Count -gt 5) {
    Write-Host "  [!] $($logons4625.Count) failed logons in the last $DaysBack days — check for brute force" -ForegroundColor Red
}

# -------------------------------------------------------
# EVENT ID 4672 — Special Privileges Assigned (Admin Logon)
# -------------------------------------------------------
Write-Host ""
Write-Host "  [EVENT 4672] Special Privileges Assigned" -ForegroundColor Cyan

$privs4672 = Export-EventQuery -Name "4672-special-privileges" -LogName "Security" -EventIds @(4672) -ExtractFields {
    param($msg)
    @{
        Account_Name   = if ($msg -match "Account Name:\s+(\S+)") { $Matches[1] } else { "" }
        Account_Domain = if ($msg -match "Account Domain:\s+(\S+)") { $Matches[1] } else { "" }
        Logon_ID       = if ($msg -match "Logon ID:\s+(\S+)") { $Matches[1] } else { "" }
    }
}

# Filter out expected SYSTEM/service accounts
$suspAdminLogons = $logons4624 | Where-Object {
    $_.Logon_Type -in @("10", "3") -and
    $_.Account_Name -notmatch "^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|\$$)"
}

if ($suspAdminLogons.Count -gt 0) {
    Write-Host "  [!] Suspicious admin logons (Type 3 or 10) detected:" -ForegroundColor Red
    $suspAdminLogons | Select-Object TimeCreated, Account_Name, Logon_Type, Source_IP | Format-Table -AutoSize
}

# -------------------------------------------------------
# EVENT ID 4698 — Scheduled Task Created
# -------------------------------------------------------
Write-Host ""
Write-Host "  [EVENT 4698] Scheduled Task Created" -ForegroundColor Cyan

$tasks4698 = Export-EventQuery -Name "4698-scheduled-task-created" -LogName "Security" -EventIds @(4698) -ExtractFields {
    param($msg)
    @{
        Task_Name     = if ($msg -match "Task Name:\s+(.+?)\n") { $Matches[1].Trim() } else { "" }
        Subject_User  = if ($msg -match "Subject:.*?Account Name:\s+(\S+)") { $Matches[1] } else { "" }
    }
}

if ($tasks4698.Count -gt 0) {
    Write-Host "  [!] $($tasks4698.Count) scheduled task creation event(s) — review for persistence" -ForegroundColor Red
}

# -------------------------------------------------------
# EVENT ID 7045 — New Service Installed
# -------------------------------------------------------
Write-Host ""
Write-Host "  [EVENT 7045] New Service Installed" -ForegroundColor Cyan

$services7045 = Export-EventQuery -Name "7045-new-service-installed" -LogName "System" -EventIds @(7045) -ExtractFields {
    param($msg)
    @{
        Service_Name    = if ($msg -match "Service Name:\s+(.+?)\n") { $Matches[1].Trim() } else { "" }
        Service_Path    = if ($msg -match "Service File Name:\s+(.+?)\n") { $Matches[1].Trim() } else { "" }
        Service_Account = if ($msg -match "Service Account:\s+(\S+)") { $Matches[1] } else { "" }
        Service_Type    = if ($msg -match "Service Type:\s+(.+?)\n") { $Matches[1].Trim() } else { "" }
    }
}

if ($services7045.Count -gt 0) {
    Write-Host "  [!] $($services7045.Count) new service installation event(s) — review for persistence" -ForegroundColor Red
}

# -------------------------------------------------------
# EVENT ID 4720 — User Account Created
# -------------------------------------------------------
Write-Host ""
Write-Host "  [EVENT 4720] User Account Created" -ForegroundColor Cyan

$newUsers4720 = Export-EventQuery -Name "4720-user-created" -LogName "Security" -EventIds @(4720) -ExtractFields {
    param($msg)
    @{
        New_Account     = if ($msg -match "New Account:.*?Account Name:\s+(\S+)") { $Matches[1] } else { "" }
        Created_By      = if ($msg -match "Subject:.*?Account Name:\s+(\S+)") { $Matches[1] } else { "" }
    }
}

if ($newUsers4720.Count -gt 0) {
    Write-Host "  [!] $($newUsers4720.Count) new user account(s) created — verify authorization" -ForegroundColor Red
}

# -------------------------------------------------------
# EVENT ID 4732 — User Added to Security Group
# -------------------------------------------------------
Write-Host ""
Write-Host "  [EVENT 4732] User Added to Security Group" -ForegroundColor Cyan

Export-EventQuery -Name "4732-group-membership-added" -LogName "Security" -EventIds @(4732) | Out-Null

# -------------------------------------------------------
# SUMMARY
# -------------------------------------------------------
Write-Host ""
Write-Host "============================================================" -ForegroundColor Blue
Write-Host "  EVENT LOG EXPORT COMPLETE" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Blue
Write-Host ""
Write-Host "  CSV Files exported to: $OutputDir" -ForegroundColor Green
Write-Host ""
Write-Host "  Files:" -ForegroundColor Yellow
Get-ChildItem $OutputDir | ForEach-Object {
    Write-Host "    $($_.Name) ($([math]::Round($_.Length/1KB, 1)) KB)" -ForegroundColor Gray
}
Write-Host ""
Write-Host "  To import into Splunk:" -ForegroundColor Yellow
Write-Host "    1. Settings > Add Data > Upload > select CSV files" -ForegroundColor Gray
Write-Host "    2. Or copy to Splunk monitor folder and set up inputs.conf" -ForegroundColor Gray
Write-Host ""
Write-Host "  MarkKings Group LLC | By Akam Dasi" -ForegroundColor Blue
Write-Host ""
