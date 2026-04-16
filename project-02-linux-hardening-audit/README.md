# Project 02 — Linux System Hardening Audit

> **MarkKings Group LLC | By Akam Dasi**
> **Difficulty:** ★ Beginner | **Estimated Time:** 2–4 Hours

---

## Scenario

A newly provisioned Ubuntu Server 22.04 LTS is being prepared for production deployment as an internal application server at MarkKings Group LLC. Before go-live, you must perform a comprehensive security audit against the CIS Ubuntu Linux Benchmark Level 1 and apply hardening configurations. Your output will be a signed audit checklist with findings, risk ratings, and remediation actions for each control.

---

## Learning Objectives

By completing this project you will be able to:
- Perform a baseline security audit on a fresh Ubuntu Linux server
- Enumerate users, open ports, SUID/SGID binaries, and world-writable files
- Apply the top 10 CIS Ubuntu Level 1 Benchmark controls
- Produce a professional audit checklist with findings and risk ratings
- Write and execute automated audit and hardening bash scripts

---

## Prerequisites

| Requirement | Details |
|---|---|
| VM Software | VirtualBox 7.x or VMware Workstation |
| Target VM | Ubuntu Server 22.04 LTS |
| RAM | Minimum 2 GB allocated to Ubuntu VM |
| Disk Space | 20 GB free |
| Network Mode | NAT or Host-Only |
| Account | sudo-capable user account |

> **TIP:** You can also use any existing Ubuntu Desktop or Server VM. The audit will still be valuable even on a system with software already installed.

---

## Lab Setup

### Step 1 — Install Ubuntu Server 22.04

1. Download Ubuntu Server 22.04 ISO from https://ubuntu.com/download/server
2. Create new VM in VirtualBox: **New > Linux > Ubuntu 64-bit**
3. Allocate 2 GB RAM, 20 GB disk (dynamically allocated)
4. Attach the ISO and complete the Ubuntu Server installer
5. Note your username — it must have `sudo` access

### Step 2 — Update the System First

```bash
sudo apt update && sudo apt upgrade -y
```

**Expected Output:** Packages download and install. System is at latest patch level.

### Step 3 — Clone or Copy Project Files to the VM

```bash
# Option A: If git is available
sudo apt install -y git
git clone [your-repo-url] ~/cybersecurity-projects

# Option B: Copy files manually via shared folder or SCP
```

---

## Project Steps

### Step 1 — System Baseline Collection

Gather basic system information before any changes:

```bash
# Operating system details
uname -a
cat /etc/os-release

# System uptime and load
uptime

# Kernel version
uname -r

# Installed packages count
dpkg -l | wc -l

# Current logged-in users
who
w

# Last logins
last | head -20
```

**Expected Output:** OS name, version, kernel release date, uptime. Record these in the audit checklist.

> **Troubleshooting:** If `last` shows no entries, the system may be newly installed with no prior logins — this is expected.

---

### Step 2 — Enumerate Users with Login Shells

```bash
# All users with a login shell (not /usr/sbin/nologin or /bin/false)
cat /etc/passwd | grep -v 'nologin\|false' | awk -F: '{print $1, $7}'

# Users with UID 0 (root-level)
awk -F: '$3 == 0 {print $1}' /etc/passwd

# Users in the sudo group
getent group sudo

# Users with a home directory
ls -la /home/
```

**Expected Output:** A list of user accounts. Typically you should see only system users and your own account. Any unexpected user with a login shell is a finding.

---

### Step 3 — Find World-Writable Files and Directories

```bash
# World-writable files (excluding /proc and /sys)
sudo find / -xdev -type f -perm -0002 -not -path "/proc/*" -not -path "/sys/*" 2>/dev/null

# World-writable directories
sudo find / -xdev -type d -perm -0002 -not -path "/proc/*" -not -path "/sys/*" 2>/dev/null

# Sticky bit check (world-writable directories SHOULD have sticky bit)
sudo find / -xdev -type d -perm -0002 -not -perm -1000 -not -path "/proc/*" 2>/dev/null
```

**Expected Output:** Some world-writable directories like `/tmp` are expected and normal. Files outside of `/tmp` or `/var/tmp` should be investigated.

> **Risk:** World-writable files can be modified by any local user — potential privilege escalation vector.

---

### Step 4 — Find SUID and SGID Binaries

```bash
# Find all SUID binaries (run as owner, typically root)
sudo find / -xdev -type f -perm -4000 -not -path "/proc/*" 2>/dev/null

# Find all SGID binaries (run as group)
sudo find / -xdev -type f -perm -2000 -not -path "/proc/*" 2>/dev/null

# Combined output with human-readable permissions
sudo find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -not -path "/proc/*" 2>/dev/null -exec ls -la {} \;
```

**Expected Output:** Common legitimate SUID binaries include `/usr/bin/sudo`, `/usr/bin/passwd`, `/usr/bin/su`. Any unfamiliar SUID binary should be investigated.

---

### Step 5 — Check Listening Services and Open Ports

```bash
# All listening TCP/UDP ports with process names
sudo ss -tlnp
sudo ss -ulnp

# Alternative using netstat (if installed)
sudo netstat -tlnp
sudo netstat -ulnp

# Check for services listening on all interfaces (0.0.0.0) vs localhost (127.0.0.1)
sudo ss -tlnp | grep '0.0.0.0'
```

**Expected Output:** Each line shows port, protocol, process name, and PID. Services listening on `0.0.0.0` are accessible from the network. Services on `127.0.0.1` are local only.

> **Finding to document:** Any service listening on 0.0.0.0 that is not required.

---

### Step 6 — Review Cron Jobs

```bash
# Root crontab
sudo crontab -l

# User crontabs
for user in $(cut -d: -f1 /etc/passwd); do
    cron=$(sudo crontab -u "$user" -l 2>/dev/null)
    if [[ -n "$cron" ]]; then
        echo "=== Crontab for $user ==="
        echo "$cron"
    fi
done

# System-wide cron jobs
ls -la /etc/cron.*
cat /etc/crontab
sudo find /etc/cron* -type f | sort
```

**Expected Output:** A list of scheduled tasks. Unexpected cron jobs can indicate persistence mechanisms.

---

### Step 7 — Apply CIS Ubuntu Benchmark Level 1 Controls

For each control, run the audit command first, then the remediation command.

#### Control 1 — Disable USB Storage

```bash
# Audit: Check if usb-storage module is disabled
grep -r "install usb-storage" /etc/modprobe.d/

# Remediation:
echo "install usb-storage /bin/true" | sudo tee /etc/modprobe.d/usb-storage.conf
sudo modprobe -r usb-storage 2>/dev/null
```

#### Control 2 — Ensure /tmp is a Separate Partition or tmpfs

```bash
# Audit:
mount | grep '/tmp'
grep '/tmp' /etc/fstab

# Remediation (configure tmpfs):
echo "tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0" | sudo tee -a /etc/fstab
sudo mount -o remount /tmp
```

#### Control 3 — Disable IPv6 if Not Required

```bash
# Audit:
sysctl net.ipv6.conf.all.disable_ipv6

# Remediation:
echo "net.ipv6.conf.all.disable_ipv6 = 1" | sudo tee -a /etc/sysctl.d/99-cis.conf
sudo sysctl -p /etc/sysctl.d/99-cis.conf
```

#### Control 4 — Configure UFW Firewall

```bash
# Audit:
sudo ufw status verbose

# Remediation:
sudo apt install -y ufw
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow ssh
sudo ufw enable
```

#### Control 5 — Secure SSH Configuration

```bash
# Audit:
grep -E "PermitRootLogin|PasswordAuthentication|X11Forwarding|MaxAuthTries" /etc/ssh/sshd_config

# Remediation:
sudo sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
sudo sed -i 's/^#*X11Forwarding.*/X11Forwarding no/' /etc/ssh/sshd_config
sudo sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 4/' /etc/ssh/sshd_config
sudo systemctl restart sshd
```

#### Control 6 — Set Restrictive umask

```bash
# Audit:
umask
grep "umask" /etc/profile /etc/bash.bashrc

# Remediation:
echo "umask 027" | sudo tee -a /etc/profile
echo "umask 027" | sudo tee -a /etc/bash.bashrc
```

#### Control 7 — Configure Password Policy

```bash
# Audit:
grep -E "PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_MIN_LEN|PASS_WARN_AGE" /etc/login.defs

# Remediation:
sudo sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' /etc/login.defs
sudo sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   7/' /etc/login.defs
sudo sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   14/' /etc/login.defs
```

#### Control 8 — Disable Unused Daemons (e.g., avahi-daemon, cups)

```bash
# Audit:
sudo systemctl is-enabled avahi-daemon cups rsync rpcbind 2>/dev/null

# Remediation:
for svc in avahi-daemon cups rsync rpcbind; do
    sudo systemctl disable --now "$svc" 2>/dev/null && echo "Disabled $svc"
done
```

#### Control 9 — Restrict Cron to Authorized Users

```bash
# Audit:
ls -la /etc/cron.allow /etc/cron.deny 2>/dev/null

# Remediation:
sudo touch /etc/cron.allow
sudo chmod 600 /etc/cron.allow
sudo rm -f /etc/cron.deny
```

#### Control 10 — Enable Auditd Logging

```bash
# Audit:
sudo systemctl status auditd

# Remediation:
sudo apt install -y auditd
sudo systemctl enable --now auditd
echo "-w /etc/passwd -p wa -k passwd_changes" | sudo tee -a /etc/audit/rules.d/audit.rules
sudo auditctl -R /etc/audit/rules.d/audit.rules
```

---

### Step 8 — Run the Automated Scripts

For efficient audit and hardening, use the included scripts:

```bash
# Automated audit (generates report)
chmod +x audit.sh
sudo ./audit.sh

# Review the generated report
cat audit-report-$(date +%Y%m%d).txt

# Apply hardening (after reviewing the audit report)
chmod +x hardening.sh
sudo ./hardening.sh
```

---

## Expected Deliverables

- [ ] Completed audit checklist (`solutions/audit_checklist_template.md`)
- [ ] Audit script output file (`audit-report-YYYYMMDD.txt`)
- [ ] Before/after comparison of `ss -tlnp` output
- [ ] UFW rules showing firewall is enabled
- [ ] Hardened SSH config (`/etc/ssh/sshd_config`)

---

## Common Troubleshooting

| Problem | Solution |
|---|---|
| `sudo: command not found` | Install sudo: `apt install sudo`, add user: `usermod -aG sudo username` |
| `ss: command not found` | Install: `sudo apt install iproute2` |
| UFW blocks SSH, locked out | Use VirtualBox console to access VM directly |
| `find` command takes too long | Add `-xdev` flag to skip external filesystems |
| Service won't disable | Check if service is a system dependency: `systemctl list-dependencies --reverse [service]` |
| `sshd` fails to restart after config change | Test config first: `sudo sshd -t` |

---

## References

- [CIS Ubuntu Linux 22.04 Benchmark](https://www.cisecurity.org/benchmark/ubuntu_linux)
- [Ubuntu Security Guide](https://ubuntu.com/security/certifications/docs/usg)
- [Ubuntu UFW Documentation](https://help.ubuntu.com/community/UFW)
- [Linux Audit Daemon (auditd)](https://linux.die.net/man/8/auditd)

---

*MarkKings Group LLC | By Akam Dasi | Project 02 — Linux System Hardening Audit*
