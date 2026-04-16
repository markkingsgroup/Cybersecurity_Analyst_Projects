# Linux Security Audit Checklist

> **MarkKings Group LLC | By Akam Dasi**
> CIS Ubuntu Linux 22.04 Benchmark — Level 1
> **Template Version:** 1.0 | **Classification:** INTERNAL

---

## Audit Information

| Field | Value |
|---|---|
| **Audit Date** | [YYYY-MM-DD] |
| **Auditor** | Akam Dasi |
| **Organization** | MarkKings Group LLC |
| **System Hostname** | [hostname] |
| **IP Address** | [IP] |
| **OS Version** | Ubuntu Server 22.04.x LTS |
| **Kernel Version** | [uname -r output] |
| **Audit Scope** | CIS Ubuntu Linux Benchmark Level 1 |
| **Audit Type** | [ ] Initial  [ ] Follow-up  [ ] Periodic |

---

## Risk Rating Scale

| Rating | Score | Description |
|---|---|---|
| **CRITICAL** | 9.0–10.0 | Immediate exploitation likely, severe impact |
| **HIGH** | 7.0–8.9 | Significant risk, exploitation likely with low effort |
| **MEDIUM** | 4.0–6.9 | Moderate risk, requires some skill or access |
| **LOW** | 0.1–3.9 | Limited risk, minimal impact |
| **PASS** | N/A | Control is properly implemented |

---

## Section 1 — Initial System Assessment

### 1.1 System Baseline

| # | Check | Command | Finding | Status |
|---|---|---|---|---|
| 1.1.1 | OS Version recorded | `cat /etc/os-release` | | |
| 1.1.2 | Kernel version recorded | `uname -r` | | |
| 1.1.3 | Uptime recorded | `uptime` | | |
| 1.1.4 | Currently logged-in users | `who` | | |
| 1.1.5 | Recent login history | `last \| head -20` | | |

---

## Section 2 — User Account Controls

| CIS Control | Description | Command | Finding | Risk | Status | Remediation |
|---|---|---|---|---|---|---|
| 5.4.1 | Only root has UID 0 | `awk -F: '$3==0' /etc/passwd` | | | | |
| 5.4.2 | No empty passwords | `awk -F: '$2==""' /etc/shadow` | | | | |
| 5.4.3 | Password max age ≤ 90 days | `grep PASS_MAX_DAYS /etc/login.defs` | | | | |
| 5.4.4 | Password min age ≥ 7 days | `grep PASS_MIN_DAYS /etc/login.defs` | | | | |
| 5.4.5 | Password warning ≥ 7 days | `grep PASS_WARN_AGE /etc/login.defs` | | | | |
| 5.4.6 | Inactive accounts locked ≤ 30 days | `useradd -D \| grep INACTIVE` | | | | |
| 5.4.7 | Default shell timeout configured | `grep TMOUT /etc/profile` | | | | |
| 5.5.1 | Restrict su to wheel/sudo group | `grep pam_wheel /etc/pam.d/su` | | | | |
| 5.6.1 | Root login restricted | `grep PermitRootLogin /etc/ssh/sshd_config` | | | | |

**Section 2 Summary:**
- Controls Passing: ___
- Controls Failing: ___
- Controls Warned: ___

---

## Section 3 — File System Security

| CIS Control | Description | Command | Finding | Risk | Status | Remediation |
|---|---|---|---|---|---|---|
| 1.1.1.1 | cramfs filesystem disabled | `modprobe -n -v cramfs` | | | | |
| 1.1.1.2 | freevxfs filesystem disabled | `modprobe -n -v freevxfs` | | | | |
| 1.1.1.3 | jffs2 filesystem disabled | `modprobe -n -v jffs2` | | | | |
| 1.1.2 | /tmp configured with noexec,nosuid,nodev | `mount \| grep /tmp` | | | | |
| 1.1.8 | noexec on /dev/shm | `mount \| grep /dev/shm` | | | | |
| 6.1.1 | /etc/passwd permissions 644 | `stat /etc/passwd` | | | | |
| 6.1.2 | /etc/shadow permissions 640 | `stat /etc/shadow` | | | | |
| 6.1.3 | /etc/group permissions 644 | `stat /etc/group` | | | | |
| 6.1.10 | No world-writable files | `find / -xdev -perm -0002 -type f` | | | | |
| 6.1.11 | No unowned files | `find / -xdev -nouser -ls` | | | | |
| 6.1.12 | No ungrouped files | `find / -xdev -nogroup -ls` | | | | |
| 6.2.1 | No SUID programs beyond expected | `find / -xdev -perm -4000 -type f` | | | | |

**Section 3 Summary:**
- Controls Passing: ___
- Controls Failing: ___
- Controls Warned: ___

---

## Section 4 — Network Security

| CIS Control | Description | Command | Finding | Risk | Status | Remediation |
|---|---|---|---|---|---|---|
| 3.1.1 | IP forwarding disabled | `sysctl net.ipv4.ip_forward` | | | | |
| 3.1.2 | Packet redirect sending disabled | `sysctl net.ipv4.conf.all.send_redirects` | | | | |
| 3.2.1 | Source routed packets blocked | `sysctl net.ipv4.conf.all.accept_source_route` | | | | |
| 3.2.2 | ICMP redirects blocked | `sysctl net.ipv4.conf.all.accept_redirects` | | | | |
| 3.2.3 | Secure ICMP redirects blocked | `sysctl net.ipv4.conf.all.secure_redirects` | | | | |
| 3.2.4 | Suspicious packets logged | `sysctl net.ipv4.conf.all.log_martians` | | | | |
| 3.2.7 | TCP SYN Cookies enabled | `sysctl net.ipv4.tcp_syncookies` | | | | |
| 3.3.1 | IPv6 disabled (if not required) | `sysctl net.ipv6.conf.all.disable_ipv6` | | | | |
| 3.4.1 | UFW installed | `dpkg -l ufw` | | | | |
| 3.4.2 | UFW active | `ufw status` | | | | |
| 3.4.3 | Default deny incoming | `ufw status verbose` | | | | |
| 3.5.1 | dccp disabled | `modprobe -n -v dccp` | | | | |
| 3.5.2 | sctp disabled | `modprobe -n -v sctp` | | | | |

**Section 4 Summary:**
- Controls Passing: ___
- Controls Failing: ___
- Controls Warned: ___

---

## Section 5 — SSH Configuration

| CIS Control | Description | Setting | Current Value | Required Value | Status |
|---|---|---|---|---|---|
| 5.2.2 | SSH Protocol 2 | Protocol | | 2 | |
| 5.2.3 | SSH LogLevel INFO | LogLevel | | INFO | |
| 5.2.4 | SSH X11 Forwarding disabled | X11Forwarding | | no | |
| 5.2.5 | SSH MaxAuthTries ≤ 4 | MaxAuthTries | | 4 | |
| 5.2.6 | SSH IgnoreRhosts enabled | IgnoreRhosts | | yes | |
| 5.2.7 | SSH HostbasedAuthentication disabled | HostbasedAuthentication | | no | |
| 5.2.8 | SSH Root login disabled | PermitRootLogin | | no | |
| 5.2.9 | SSH PermitEmptyPasswords disabled | PermitEmptyPasswords | | no | |
| 5.2.10 | SSH PermitUserEnvironment disabled | PermitUserEnvironment | | no | |
| 5.2.11 | SSH Banner configured | Banner | | /etc/issue.net | |
| 5.2.15 | SSH ClientAliveInterval set | ClientAliveInterval | | 300 | |
| 5.2.16 | SSH LoginGraceTime set | LoginGraceTime | | 60 | |

**Section 5 Summary:**
- Controls Passing: ___
- Controls Failing: ___
- Controls Warned: ___

---

## Section 6 — Logging and Auditing

| CIS Control | Description | Command | Finding | Risk | Status | Remediation |
|---|---|---|---|---|---|---|
| 4.1.1 | auditd installed | `dpkg -l auditd` | | | | |
| 4.1.2 | auditd service enabled | `systemctl is-enabled auditd` | | | | |
| 4.1.3 | auditd service running | `systemctl is-active auditd` | | | | |
| 4.1.4 | Audit log storage size configured | `/etc/audit/auditd.conf` | | | | |
| 4.1.14 | Audit passwd changes | `grep passwd /etc/audit/rules.d/*` | | | | |
| 4.2.1 | rsyslog installed and running | `systemctl is-active rsyslog` | | | | |
| 4.2.3 | rsyslog log file permissions | `stat /var/log/syslog` | | | | |

**Section 6 Summary:**
- Controls Passing: ___
- Controls Failing: ___
- Controls Warned: ___

---

## Section 7 — Service Configuration

| Service | Expected State | Actual State | Risk if Active | Status |
|---|---|---|---|---|
| avahi-daemon | Disabled | | Unauthenticated service discovery | |
| cups | Disabled (if no printing needed) | | Printing service exposure | |
| isc-dhcp-server | Disabled | | DHCP server exposure | |
| slapd (LDAP) | Disabled | | LDAP directory exposure | |
| nfs-server | Disabled | | File share exposure | |
| bind9 | Disabled | | DNS server exposure | |
| vsftpd | Disabled | | FTP in cleartext | |
| apache2/nginx | Disabled (unless web server) | | Web service exposure | |
| rpcbind | Disabled | | RPC port mapping exposure | |

**Section 7 Summary:**
- Controls Passing: ___
- Controls Failing: ___
- Controls Warned: ___

---

## Overall Findings Summary

| Section | Checks | Passing | Failing | Warnings |
|---|---|---|---|---|
| User Accounts | | | | |
| File System | | | | |
| Network | | | | |
| SSH | | | | |
| Logging | | | | |
| Services | | | | |
| **TOTAL** | | | | |

---

## Top Findings (Prioritized Remediation List)

| Priority | Finding | CIS Control | Risk | Recommended Remediation | Target Date |
|---|---|---|---|---|---|
| 1 | | | CRITICAL | | Immediate |
| 2 | | | HIGH | | 7 days |
| 3 | | | HIGH | | 7 days |
| 4 | | | MEDIUM | | 30 days |
| 5 | | | MEDIUM | | 30 days |

---

## Remediation Evidence

*After applying hardening.sh or manual fixes, document evidence here.*

| Control | Before | After | Date Fixed | Verified By |
|---|---|---|---|---|
| | | | | |

---

## Sign-Off

| Role | Name | Signature | Date |
|---|---|---|---|
| Auditor | Akam Dasi | | |
| System Owner | | | |
| Security Manager | | | |

---

*MarkKings Group LLC | By Akam Dasi | Project 02 — CIS Ubuntu Audit Checklist Template*
