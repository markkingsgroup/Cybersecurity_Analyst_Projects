#!/bin/bash
# ============================================================
# hardening.sh — Ubuntu Linux Hardening Script
# Project 02: Linux System Hardening Audit
# MarkKings Group LLC | By Akam Dasi
#
# PURPOSE: Applies CIS Ubuntu Linux Benchmark Level 1
#          hardening controls to an Ubuntu 22.04 server.
#
# USAGE:   sudo ./hardening.sh
#
# WARNING: Run audit.sh FIRST and review findings before
#          applying hardening. Some changes may affect
#          system functionality. Test in a lab VM only.
#          Always take a VM snapshot before running.
# ============================================================

set -euo pipefail

# -------------------------------------------------------
# Configuration
# -------------------------------------------------------
TIMESTAMP=$(date +"%Y%m%d-%H%M%S")
LOG_FILE="hardening-log-$TIMESTAMP.txt"
BACKUP_DIR="/root/hardening-backups-$TIMESTAMP"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

APPLIED=0
SKIPPED=0

# -------------------------------------------------------
# Helper functions
# -------------------------------------------------------
log() { echo "$1" | tee -a "$LOG_FILE"; }
section() {
    echo "" | tee -a "$LOG_FILE"
    echo "================================================================" | tee -a "$LOG_FILE"
    echo "  $1" | tee -a "$LOG_FILE"
    echo "================================================================" | tee -a "$LOG_FILE"
}
applied() { echo -e "  ${GREEN}[APPLIED]${NC} $1" | tee -a "$LOG_FILE"; ((APPLIED++)); }
skipped() { echo -e "  ${YELLOW}[SKIPPED]${NC} $1" | tee -a "$LOG_FILE"; ((SKIPPED++)); }
warn()    { echo -e "  ${YELLOW}[WARN]${NC} $1" | tee -a "$LOG_FILE"; }
err()     { echo -e "  ${RED}[ERROR]${NC} $1" | tee -a "$LOG_FILE"; }

backup_file() {
    local file="$1"
    if [[ -f "$file" ]]; then
        local backup_path="$BACKUP_DIR$(dirname "$file")"
        mkdir -p "$backup_path"
        cp "$file" "$backup_path/$(basename "$file").bak-$TIMESTAMP"
        log "  Backed up: $file"
    fi
}

# -------------------------------------------------------
# Root check
# -------------------------------------------------------
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[ERROR] Must be run as root. Use: sudo ./hardening.sh${NC}"
    exit 1
fi

# -------------------------------------------------------
# Safety prompt
# -------------------------------------------------------
echo -e "${RED}============================================================${NC}"
echo -e "${RED}  WARNING: This script modifies system security settings    ${NC}"
echo -e "${RED}  Take a VM snapshot BEFORE proceeding.                     ${NC}"
echo -e "${RED}============================================================${NC}"
echo ""
read -p "Have you taken a VM snapshot? Continue? (yes/no): " CONFIRM
if [[ "$CONFIRM" != "yes" ]]; then
    echo "Aborted. Take a VM snapshot first, then re-run."
    exit 0
fi

# Create backup directory
mkdir -p "$BACKUP_DIR"

# -------------------------------------------------------
# Report Header
# -------------------------------------------------------
cat <<HEADER | tee "$LOG_FILE"
================================================================
  LINUX HARDENING LOG
  MarkKings Group LLC | By Akam Dasi
  Project 02: Linux System Hardening Audit
  Date: $(date)
  Hostname: $(hostname)
================================================================
HEADER

# -------------------------------------------------------
# 1. SYSTEM UPDATES
# -------------------------------------------------------
section "1. SYSTEM UPDATES"

log "Updating package list and upgrading installed packages..."
apt-get update -qq 2>&1 | tee -a "$LOG_FILE"
apt-get upgrade -y 2>&1 | tee -a "$LOG_FILE"
applied "System packages updated to latest"

# Install unattended-upgrades for automatic security patches
if ! dpkg -l unattended-upgrades 2>/dev/null | grep -q '^ii'; then
    apt-get install -y unattended-upgrades 2>&1 | tee -a "$LOG_FILE"
    dpkg-reconfigure -plow unattended-upgrades
    applied "unattended-upgrades installed and configured"
else
    skipped "unattended-upgrades already installed"
fi

# -------------------------------------------------------
# 2. KERNEL HARDENING (sysctl)
# -------------------------------------------------------
section "2. KERNEL HARDENING"

SYSCTL_CONF="/etc/sysctl.d/99-cis-hardening.conf"
backup_file "$SYSCTL_CONF"

cat > "$SYSCTL_CONF" <<'SYSCTL'
# CIS Ubuntu Benchmark — Kernel Hardening
# MarkKings Group LLC | By Akam Dasi

# Disable IPv4 source routing
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0

# Disable ICMP redirects
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Enable TCP SYN cookies (prevent SYN flood)
net.ipv4.tcp_syncookies = 1

# Ignore ICMP broadcast requests
net.ipv4.icmp_echo_ignore_broadcasts = 1

# Ignore bogus ICMP errors
net.ipv4.icmp_ignore_bogus_error_responses = 1

# Log packets with impossible addresses
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# Disable IP forwarding (unless this is a router)
net.ipv4.ip_forward = 0

# Disable IPv6 (if not required)
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1

# Harden kernel pointer exposure
kernel.kptr_restrict = 2

# Restrict dmesg access
kernel.dmesg_restrict = 1

# Randomize virtual address space (ASLR)
kernel.randomize_va_space = 2

# Restrict ptrace
kernel.yama.ptrace_scope = 1
SYSCTL

sysctl -p "$SYSCTL_CONF" 2>&1 | tee -a "$LOG_FILE"
applied "Kernel security parameters applied via sysctl"

# -------------------------------------------------------
# 3. FILESYSTEM HARDENING
# -------------------------------------------------------
section "3. FILESYSTEM HARDENING"

# Disable USB storage
MODPROBE_CONF="/etc/modprobe.d/cis-hardening.conf"
backup_file "$MODPROBE_CONF"
{
    echo "# Disable unused filesystem types — CIS Benchmark"
    echo "install usb-storage /bin/true"
    echo "install cramfs /bin/true"
    echo "install freevxfs /bin/true"
    echo "install jffs2 /bin/true"
    echo "install hfs /bin/true"
    echo "install hfsplus /bin/true"
    echo "install udf /bin/true"
} > "$MODPROBE_CONF"
applied "Disabled unused filesystem modules (USB, cramfs, hfs, etc.)"

# Secure /tmp with noexec,nosuid,nodev
if ! grep -q "/tmp" /etc/fstab; then
    backup_file "/etc/fstab"
    echo "tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev,size=1G 0 0" >> /etc/fstab
    mount -o remount /tmp 2>/dev/null || warn "Could not remount /tmp — will apply on next reboot"
    applied "Configured /tmp as tmpfs with noexec,nosuid,nodev"
else
    skipped "/tmp already in fstab — verify noexec,nosuid,nodev options manually"
fi

# -------------------------------------------------------
# 4. USER ACCOUNT SECURITY
# -------------------------------------------------------
section "4. USER ACCOUNT SECURITY"

# Password policy
backup_file "/etc/login.defs"
sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' /etc/login.defs
sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   7/' /etc/login.defs
sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   14/' /etc/login.defs
applied "Password policy set: MAX_DAYS=90, MIN_DAYS=7, WARN_AGE=14"

# Set restrictive umask
for profile in /etc/profile /etc/bash.bashrc; do
    backup_file "$profile"
    if ! grep -q "umask 027" "$profile"; then
        echo "umask 027" >> "$profile"
        applied "umask 027 added to $profile"
    else
        skipped "umask 027 already in $profile"
    fi
done

# Lock inactive accounts after 30 days
useradd -D -f 30
applied "Inactive account lockout set to 30 days"

# -------------------------------------------------------
# 5. SSH HARDENING
# -------------------------------------------------------
section "5. SSH HARDENING"

SSHD_CONFIG="/etc/ssh/sshd_config"
if [[ -f "$SSHD_CONFIG" ]]; then
    backup_file "$SSHD_CONFIG"

    # Apply settings
    declare -A SSH_SETTINGS=(
        ["PermitRootLogin"]="no"
        ["X11Forwarding"]="no"
        ["MaxAuthTries"]="4"
        ["IgnoreRhosts"]="yes"
        ["HostbasedAuthentication"]="no"
        ["PermitEmptyPasswords"]="no"
        ["AllowAgentForwarding"]="no"
        ["ClientAliveInterval"]="300"
        ["ClientAliveCountMax"]="3"
        ["LoginGraceTime"]="60"
        ["MaxSessions"]="4"
        ["Protocol"]="2"
    )

    for key in "${!SSH_SETTINGS[@]}"; do
        value="${SSH_SETTINGS[$key]}"
        if grep -qE "^#?$key" "$SSHD_CONFIG"; then
            sed -i "s|^#*\s*$key.*|$key $value|" "$SSHD_CONFIG"
        else
            echo "$key $value" >> "$SSHD_CONFIG"
        fi
    done

    # Create login banner
    cat > /etc/issue.net <<'BANNER'
****************************************************************************
NOTICE: This system is for authorized use only. All activities are logged
and monitored. Unauthorized access is prohibited and will be prosecuted.
MarkKings Group LLC
****************************************************************************
BANNER
    if ! grep -q "^Banner" "$SSHD_CONFIG"; then
        echo "Banner /etc/issue.net" >> "$SSHD_CONFIG"
    fi

    # Test SSH config before restarting
    if sshd -t 2>&1 | tee -a "$LOG_FILE"; then
        systemctl restart sshd
        applied "SSH hardening applied and sshd restarted"
    else
        err "SSH config test failed — reverting to backup"
        cp "$BACKUP_DIR/etc/ssh/sshd_config.bak-$TIMESTAMP" "$SSHD_CONFIG"
    fi
else
    skipped "SSH server not installed"
fi

# -------------------------------------------------------
# 6. FIREWALL (UFW)
# -------------------------------------------------------
section "6. FIREWALL (UFW)"

if ! command -v ufw &>/dev/null; then
    apt-get install -y ufw 2>&1 | tee -a "$LOG_FILE"
fi

ufw --force reset > /dev/null 2>&1
ufw default deny incoming
ufw default allow outgoing
ufw allow ssh comment "Allow SSH"
ufw --force enable
applied "UFW configured: deny incoming, allow outgoing, allow SSH"

log "UFW status:"
ufw status verbose | tee -a "$LOG_FILE"

# -------------------------------------------------------
# 7. DISABLE UNUSED SERVICES
# -------------------------------------------------------
section "7. DISABLE UNUSED SERVICES"

SERVICES_TO_DISABLE=("avahi-daemon" "cups" "isc-dhcp-server" "isc-dhcp-server6" "slapd" "nfs-server" "rpcbind" "bind9" "vsftpd" "apache2" "dovecot" "smbd" "squid" "snmpd" "rsync" "nis")

for svc in "${SERVICES_TO_DISABLE[@]}"; do
    if systemctl list-unit-files | grep -q "^$svc.service"; then
        if systemctl is-enabled "$svc" &>/dev/null; then
            systemctl disable --now "$svc" 2>/dev/null || true
            applied "Disabled service: $svc"
        else
            skipped "Service already disabled: $svc"
        fi
    fi
done

# -------------------------------------------------------
# 8. CRON RESTRICTIONS
# -------------------------------------------------------
section "8. CRON RESTRICTIONS"

# Restrict cron to root only
touch /etc/cron.allow
chmod 600 /etc/cron.allow
rm -f /etc/cron.deny
# Only add root if file is empty
if ! grep -q "root" /etc/cron.allow; then
    echo "root" > /etc/cron.allow
fi
applied "Cron restricted to authorized users (cron.allow)"

# Set correct permissions on cron directories
for crondir in /etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
    if [[ -e "$crondir" ]]; then
        chmod 700 "$crondir" 2>/dev/null || chmod 600 "$crondir" 2>/dev/null
    fi
done
applied "Cron directory permissions restricted to root"

# -------------------------------------------------------
# 9. AUDITING (auditd)
# -------------------------------------------------------
section "9. AUDIT LOGGING"

if ! dpkg -l auditd 2>/dev/null | grep -q '^ii'; then
    apt-get install -y auditd audispd-plugins 2>&1 | tee -a "$LOG_FILE"
fi

systemctl enable --now auditd

AUDIT_RULES="/etc/audit/rules.d/cis.rules"
cat > "$AUDIT_RULES" <<'AUDITRULES'
# CIS Audit Rules — MarkKings Group LLC | Akam Dasi

# Remove existing rules
-D

# Buffer size
-b 8192

# Failure mode: log
-f 1

# Monitor passwd and group changes
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity

# Monitor login configuration
-w /etc/login.defs -p wa -k login
-w /etc/security/limits.conf -p wa -k login

# Monitor sudoers
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers

# Monitor SSH config
-w /etc/ssh/sshd_config -p wa -k sshd

# Monitor cron
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron

# Monitor sysctl
-w /etc/sysctl.conf -p wa -k sysctl
-w /etc/sysctl.d/ -p wa -k sysctl

# Monitor auditd config
-w /etc/audit/auditd.conf -p wa -k auditconfig

# Log privileged command usage
-a always,exit -F arch=b64 -S execve -F euid=0 -k privileged
-a always,exit -F arch=b32 -S execve -F euid=0 -k privileged

# Log failed file access attempts
-a always,exit -F arch=b64 -S open -F exit=-EACCES -k access
-a always,exit -F arch=b64 -S open -F exit=-EPERM -k access

# Log use of su and sudo
-w /bin/su -p x -k priv_esc
-w /usr/bin/sudo -p x -k priv_esc

# Make audit rules immutable (requires reboot to change)
# -e 2
AUDITRULES

auditctl -R "$AUDIT_RULES" 2>&1 | tee -a "$LOG_FILE" || warn "Some audit rules may have failed"
applied "Audit rules applied via auditd"

# -------------------------------------------------------
# FINAL SUMMARY
# -------------------------------------------------------
section "HARDENING SUMMARY"

log ""
log "  Controls Applied: $APPLIED"
log "  Controls Skipped: $SKIPPED"
log ""
log "  Backups stored in: $BACKUP_DIR"
log "  Log file: $LOG_FILE"
log ""
log "  NEXT STEPS:"
log "  1. Review this log for any errors"
log "  2. Re-run audit.sh to verify improvements"
log "  3. Test system functionality (SSH login, services)"
log "  4. Reboot to apply all kernel parameter changes"
log ""
log "  MarkKings Group LLC | By Akam Dasi"
log "================================================================"

echo ""
echo -e "${GREEN}Hardening complete: $APPLIED controls applied, $SKIPPED skipped.${NC}"
echo -e "${YELLOW}IMPORTANT: Reboot the system to ensure all changes take effect.${NC}"
echo ""
echo -e "To verify improvements, run: ${BLUE}sudo ./audit.sh${NC}"
