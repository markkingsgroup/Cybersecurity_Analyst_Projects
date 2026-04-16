#!/bin/bash
# ============================================================
# audit.sh — Linux Security Audit Script
# Project 02: Linux System Hardening Audit
# MarkKings Group LLC | By Akam Dasi
#
# PURPOSE: Performs a comprehensive CIS-aligned security audit
#          of the local Ubuntu Linux system and outputs a
#          structured report with findings and risk ratings.
#
# USAGE:   sudo ./audit.sh
# OUTPUT:  audit-report-YYYYMMDD-HHMMSS.txt in current directory
#
# WARNING: For authorized lab/testing use only.
#          Always review findings before remediation.
# ============================================================

set -euo pipefail

# -------------------------------------------------------
# Configuration
# -------------------------------------------------------
REPORT_DIR="$(pwd)"
TIMESTAMP=$(date +"%Y%m%d-%H%M%S")
REPORT_FILE="$REPORT_DIR/audit-report-$TIMESTAMP.txt"
PASS=0
FAIL=0
WARN=0

# Color codes (for terminal)
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

# -------------------------------------------------------
# Helper functions
# -------------------------------------------------------
log() {
    echo "$1" | tee -a "$REPORT_FILE"
}

section() {
    echo "" | tee -a "$REPORT_FILE"
    echo "================================================================" | tee -a "$REPORT_FILE"
    echo "  $1" | tee -a "$REPORT_FILE"
    echo "================================================================" | tee -a "$REPORT_FILE"
}

pass() {
    echo -e "  ${GREEN}[PASS]${NC} $1" | tee -a "$REPORT_FILE"
    ((PASS++))
}

fail() {
    echo -e "  ${RED}[FAIL]${NC} $1 | Risk: $2" | tee -a "$REPORT_FILE"
    ((FAIL++))
}

warn() {
    echo -e "  ${YELLOW}[WARN]${NC} $1 | Risk: $2" | tee -a "$REPORT_FILE"
    ((WARN++))
}

info() {
    echo -e "  ${BLUE}[INFO]${NC} $1" | tee -a "$REPORT_FILE"
}

# -------------------------------------------------------
# Check for root
# -------------------------------------------------------
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[ERROR] This script must be run with sudo.${NC}"
    echo "Run: sudo ./audit.sh"
    exit 1
fi

# -------------------------------------------------------
# Report Header
# -------------------------------------------------------
clear
cat <<HEADER | tee "$REPORT_FILE"
================================================================
  LINUX SECURITY AUDIT REPORT
  MarkKings Group LLC | By Akam Dasi
  Project 02: Linux System Hardening Audit
================================================================
  Audit Date:    $(date '+%Y-%m-%d %H:%M:%S %Z')
  Hostname:      $(hostname)
  Auditor:       Akam Dasi
  Organization:  MarkKings Group LLC
================================================================
HEADER

# -------------------------------------------------------
# SECTION 1: SYSTEM BASELINE
# -------------------------------------------------------
section "SECTION 1: SYSTEM BASELINE"

log "OS:          $(cat /etc/os-release | grep PRETTY_NAME | cut -d= -f2 | tr -d '"')"
log "Kernel:      $(uname -r)"
log "Architecture:$(uname -m)"
log "Uptime:      $(uptime -p 2>/dev/null || uptime)"
log "Date:        $(date)"
log ""

# -------------------------------------------------------
# SECTION 2: USER ACCOUNTS
# -------------------------------------------------------
section "SECTION 2: USER ACCOUNTS"

# 2.1 Users with login shells
info "Users with interactive login shells:"
LOGIN_USERS=$(grep -v 'nologin\|false\|sync' /etc/passwd | awk -F: '{print $1, $3, $7}')
log "$LOGIN_USERS"
log ""

# 2.2 Users with UID 0
ROOT_USERS=$(awk -F: '$3 == 0 {print $1}' /etc/passwd)
ROOT_COUNT=$(echo "$ROOT_USERS" | wc -l)
if [[ "$ROOT_COUNT" -le 1 ]] && [[ "$ROOT_USERS" == "root" ]]; then
    pass "Only 'root' has UID 0"
else
    fail "Multiple accounts with UID 0 detected: $ROOT_USERS" "CRITICAL"
fi

# 2.3 Password hashing algorithm
if grep -E '^\$6\$|^\$y\$' /etc/shadow > /dev/null 2>&1; then
    pass "Strong password hashing algorithm in use (SHA-512 or yescrypt)"
else
    warn "Unable to verify password hashing algorithm — review /etc/shadow" "MEDIUM"
fi

# 2.4 Empty passwords
EMPTY_PASS=$(awk -F: '($2 == "" || $2 == "!!" ) {print $1}' /etc/shadow 2>/dev/null | wc -l)
if [[ "$EMPTY_PASS" -eq 0 ]]; then
    pass "No accounts with empty passwords"
else
    fail "Accounts with empty or locked passwords found" "HIGH"
fi

# 2.5 Sudo group members
info "Members of sudo group:"
log "$(getent group sudo)"
log ""

# -------------------------------------------------------
# SECTION 3: FILE SYSTEM SECURITY
# -------------------------------------------------------
section "SECTION 3: FILE SYSTEM SECURITY"

# 3.1 World-writable files
info "Scanning for world-writable files (this may take a moment)..."
WW_FILES=$(find / -xdev -type f -perm -0002 -not -path "/proc/*" -not -path "/sys/*" 2>/dev/null)
WW_COUNT=$(echo "$WW_FILES" | grep -c '.' || true)
if [[ "$WW_COUNT" -eq 0 ]]; then
    pass "No world-writable files found"
else
    fail "World-writable files found: $WW_COUNT file(s)" "HIGH"
    echo "$WW_FILES" | head -20 | tee -a "$REPORT_FILE"
fi

# 3.2 World-writable directories without sticky bit
info "Checking world-writable directories without sticky bit..."
WW_DIRS=$(find / -xdev -type d -perm -0002 -not -perm -1000 -not -path "/proc/*" -not -path "/sys/*" 2>/dev/null)
WW_DIR_COUNT=$(echo "$WW_DIRS" | grep -c '.' || true)
if [[ "$WW_DIR_COUNT" -eq 0 ]]; then
    pass "All world-writable directories have sticky bit set"
else
    fail "World-writable directories WITHOUT sticky bit: $WW_DIR_COUNT" "HIGH"
    echo "$WW_DIRS" | tee -a "$REPORT_FILE"
fi

# 3.3 SUID binaries
info "SUID binaries found:"
SUID_FILES=$(find / -xdev -type f -perm -4000 -not -path "/proc/*" 2>/dev/null)
SUID_COUNT=$(echo "$SUID_FILES" | grep -c '.' || true)
log "$SUID_FILES"
warn "Review $SUID_COUNT SUID binaries above — verify all are required" "MEDIUM"

# 3.4 SGID binaries
info "SGID binaries found:"
SGID_FILES=$(find / -xdev -type f -perm -2000 -not -path "/proc/*" 2>/dev/null)
log "$SGID_FILES"

# -------------------------------------------------------
# SECTION 4: NETWORK SECURITY
# -------------------------------------------------------
section "SECTION 4: NETWORK SECURITY"

# 4.1 Listening services
info "Listening TCP/UDP services:"
log "$(ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null)"
log ""

# 4.2 IPv6 disabled
IPV6_STATUS=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)
if [[ "$IPV6_STATUS" == "1" ]]; then
    pass "IPv6 is disabled"
else
    warn "IPv6 is enabled — disable if not required" "LOW"
fi

# 4.3 IP forwarding disabled
IP_FORWARD=$(sysctl -n net.ipv4.ip_forward 2>/dev/null)
if [[ "$IP_FORWARD" == "0" ]]; then
    pass "IP forwarding is disabled"
else
    fail "IP forwarding is ENABLED — disable unless this is a router" "HIGH"
fi

# 4.4 UFW Firewall
if command -v ufw &>/dev/null; then
    UFW_STATUS=$(ufw status | head -1)
    if echo "$UFW_STATUS" | grep -q "active"; then
        pass "UFW firewall is active"
    else
        fail "UFW firewall is inactive" "HIGH"
    fi
else
    fail "UFW is not installed" "HIGH"
fi

# 4.5 Uncommon network protocols
for protocol in dccp sctp rds tipc; do
    if lsmod 2>/dev/null | grep -q "^$protocol"; then
        warn "Uncommon protocol module loaded: $protocol" "MEDIUM"
    else
        pass "Uncommon protocol not loaded: $protocol"
    fi
done

# -------------------------------------------------------
# SECTION 5: SSH CONFIGURATION
# -------------------------------------------------------
section "SECTION 5: SSH CONFIGURATION"

SSHD_CONFIG="/etc/ssh/sshd_config"

if [[ -f "$SSHD_CONFIG" ]]; then

    # 5.1 PermitRootLogin
    ROOT_LOGIN=$(grep -i "^PermitRootLogin" "$SSHD_CONFIG" | awk '{print $2}')
    if [[ "$ROOT_LOGIN" =~ ^(no|prohibit-password)$ ]]; then
        pass "SSH PermitRootLogin is set to: $ROOT_LOGIN"
    else
        fail "SSH PermitRootLogin is: ${ROOT_LOGIN:-not set (defaults to yes)}" "HIGH"
    fi

    # 5.2 Protocol version
    PROTO=$(grep -i "^Protocol" "$SSHD_CONFIG" | awk '{print $2}')
    if [[ "$PROTO" == "2" ]] || [[ -z "$PROTO" ]]; then
        pass "SSH Protocol 2 in use (default is 2)"
    else
        fail "SSH Protocol 1 in use — downgrade attack risk" "CRITICAL"
    fi

    # 5.3 X11 Forwarding
    X11=$(grep -i "^X11Forwarding" "$SSHD_CONFIG" | awk '{print $2}')
    if [[ "${X11,,}" == "no" ]]; then
        pass "SSH X11Forwarding is disabled"
    else
        warn "SSH X11Forwarding is enabled: ${X11:-not set}" "MEDIUM"
    fi

    # 5.4 MaxAuthTries
    MAX_AUTH=$(grep -i "^MaxAuthTries" "$SSHD_CONFIG" | awk '{print $2}')
    if [[ -n "$MAX_AUTH" ]] && [[ "$MAX_AUTH" -le 4 ]]; then
        pass "SSH MaxAuthTries set to $MAX_AUTH"
    else
        warn "SSH MaxAuthTries not set or above 4: ${MAX_AUTH:-not configured}" "MEDIUM"
    fi

    # 5.5 Banner
    BANNER=$(grep -i "^Banner" "$SSHD_CONFIG" | awk '{print $2}')
    if [[ -n "$BANNER" ]]; then
        pass "SSH login banner configured: $BANNER"
    else
        warn "SSH login banner not configured" "LOW"
    fi

else
    info "SSH server not installed or sshd_config not found"
fi

# -------------------------------------------------------
# SECTION 6: LOGGING AND AUDITING
# -------------------------------------------------------
section "SECTION 6: LOGGING AND AUDITING"

# 6.1 Rsyslog/syslog
if systemctl is-active rsyslog &>/dev/null || systemctl is-active syslog &>/dev/null; then
    pass "System logging daemon is running"
else
    fail "No syslog daemon running — audit logs may be missing" "HIGH"
fi

# 6.2 Auditd
if systemctl is-active auditd &>/dev/null; then
    pass "auditd is running"
else
    warn "auditd is not running — install for kernel-level audit logging" "MEDIUM"
fi

# 6.3 Log file permissions
for logfile in /var/log/syslog /var/log/auth.log /var/log/kern.log; do
    if [[ -f "$logfile" ]]; then
        PERMS=$(stat -c "%a" "$logfile")
        if [[ "$PERMS" -le 640 ]]; then
            pass "Log file $logfile permissions: $PERMS (OK)"
        else
            fail "Log file $logfile has overly permissive permissions: $PERMS" "MEDIUM"
        fi
    fi
done

# -------------------------------------------------------
# SECTION 7: CRON JOBS
# -------------------------------------------------------
section "SECTION 7: CRON JOBS"

info "System-wide cron configuration:"
log "$(ls -la /etc/cron.* 2>/dev/null)"
log ""

info "Root crontab:"
ROOT_CRON=$(crontab -l 2>/dev/null || echo "(empty)")
log "$ROOT_CRON"

# Check cron.allow
if [[ -f /etc/cron.allow ]]; then
    pass "cron.allow exists — cron access restricted to authorized users"
else
    warn "cron.allow not present — any user can schedule cron jobs" "MEDIUM"
fi

# -------------------------------------------------------
# SECTION 8: PACKAGE AND UPDATE STATUS
# -------------------------------------------------------
section "SECTION 8: PACKAGE AND UPDATE STATUS"

# Check for available updates
UPGRADABLE=$(apt list --upgradable 2>/dev/null | grep -c 'upgradable' || true)
if [[ "$UPGRADABLE" -eq 0 ]]; then
    pass "System is fully up-to-date"
else
    fail "$UPGRADABLE package(s) have available updates — system is not fully patched" "HIGH"
fi

# Check unattended-upgrades
if dpkg -l unattended-upgrades 2>/dev/null | grep -q '^ii'; then
    pass "unattended-upgrades is installed"
else
    warn "unattended-upgrades not installed — consider enabling automatic security updates" "MEDIUM"
fi

# -------------------------------------------------------
# FINAL SUMMARY
# -------------------------------------------------------
section "AUDIT SUMMARY"

TOTAL=$((PASS + FAIL + WARN))
log ""
log "  Total Checks:   $TOTAL"
log "  Passed:         $PASS"
log "  Failed:         $FAIL"
log "  Warnings:       $WARN"
log ""

if [[ "$FAIL" -gt 5 ]]; then
    log "  Overall Risk:   HIGH — Immediate remediation required"
elif [[ "$FAIL" -gt 0 ]]; then
    log "  Overall Risk:   MEDIUM — Remediation recommended"
else
    log "  Overall Risk:   LOW — System is reasonably hardened"
fi

log ""
log "  Report saved to: $REPORT_FILE"
log "  Next step: Review findings, then run hardening.sh"
log ""
log "  MarkKings Group LLC | By Akam Dasi"
log "================================================================"

echo ""
echo -e "${BLUE}Audit complete. Report: $REPORT_FILE${NC}"
echo -e "${GREEN}PASS: $PASS${NC}  ${RED}FAIL: $FAIL${NC}  ${YELLOW}WARN: $WARN${NC}"
