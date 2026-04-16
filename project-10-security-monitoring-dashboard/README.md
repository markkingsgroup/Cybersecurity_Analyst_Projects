# Project 10 — Build a Security Monitoring Dashboard (Capstone)

> **MarkKings Group LLC | By Akam Dasi**
> **Difficulty:** ★★★ Advanced | **Estimated Time:** 10–15 Hours

---

## Scenario

MarkKings Group LLC has been tasked with building a basic security operations capability from scratch for a small organization. You will design and deploy a complete lab environment: a Kali Linux attacker, Windows victim, Ubuntu server, and Splunk SIEM. You will install log collection agents, write detection rules for 5 critical threat scenarios, simulate real attacks to verify detection, build a visual security dashboard, and write a SOC runbook for each alert type. This is your capstone project — it brings together all skills from Projects 01–09.

---

## Learning Objectives

By completing this project you will be able to:
- Design a multi-VM security monitoring architecture
- Deploy Splunk Universal Forwarder for centralized log collection
- Install and configure Sysmon with production-quality configuration
- Write 5 complete Splunk detection rules covering critical threat scenarios
- Execute real attack simulations and verify detection fires
- Build a professional Splunk security dashboard from XML
- Write actionable SOC runbooks for incident response

---

## Prerequisites

| Requirement | Details |
|---|---|
| Hardware | 16 GB RAM recommended, 100 GB disk |
| Hypervisor | VirtualBox 7.x or VMware Workstation |
| Kali Linux | 2024.x OVA (attacker VM) |
| Windows 10/11 | (victim VM) |
| Ubuntu Server 22.04 | (server victim VM) |
| Splunk Enterprise | Trial or Free (SIEM VM or host machine) |

---

## Architecture

See `solutions/architecture-diagram.md` for the full text-based diagram.

```
┌─────────────────────────────────────────────────────────┐
│  MarkKings Group LLC — Security Lab                      │
│  Network: 192.168.56.0/24 (Host-Only)                   │
│                                                          │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────┐ │
│  │  Kali Linux │  │  Windows 10 │  │  Ubuntu Server  │ │
│  │  (Attacker) │  │  (Victim)   │  │  (Victim)       │ │
│  │  .100       │  │  .101       │  │  .102           │ │
│  └──────┬──────┘  └──────┬──────┘  └────────┬────────┘ │
│         │                │                   │          │
│         └────────────────┼───────────────────┘          │
│                          │                               │
│                    ┌─────▼─────┐                        │
│                    │  Splunk   │                        │
│                    │  SIEM     │                        │
│                    │  (Host)   │                        │
│                    │  :8000    │                        │
│                    └───────────┘                        │
└─────────────────────────────────────────────────────────┘
```

**Log Collection:**
- Windows 10 → Splunk UF → Windows Event Logs + Sysmon
- Ubuntu Server → Splunk UF → auth.log + syslog + UFW logs
- Kali Linux → Attack traffic → Detected via victims' logs

---

## Lab Setup

### Phase 1 — Configure VMs

#### Windows 10 Victim
1. Set network adapter to Host-Only (192.168.56.101)
2. Run `setup\install-splunk-forwarder-windows.ps1` as Administrator
3. Run `setup\install-sysmon.ps1` as Administrator

#### Ubuntu Server Victim
1. Set network adapter to Host-Only (192.168.56.102)
2. Run `setup/install-splunk-forwarder-linux.sh`

#### Kali Linux Attacker
1. Set network adapter to Host-Only (192.168.56.100)
2. This VM will run attack simulations only

#### Splunk SIEM (on host machine or dedicated VM)
1. Install Splunk Enterprise from https://www.splunk.com
2. Run at http://localhost:8000
3. Create indexes: `wineventlog`, `sysmon`, `linux_logs`

---

### Phase 2 — Deploy Detection Rules

After log data is flowing:

1. Import the detection rules:
   - Open Splunk: Settings > Searches, Reports, and Alerts
   - Or run each query from `detection-rules/alerts.spl`

2. Import the dashboard:
   - Dashboards > Create New Dashboard > Source tab
   - Paste contents of `detection-rules/dashboard.xml`

---

### Phase 3 — Simulate Attacks

Run the attack simulator from Kali:
```bash
chmod +x simulate/attack-simulator.sh
sudo ./simulate/attack-simulator.sh 192.168.56.101 192.168.56.102
```

---

## The 5 Detection Rules

| # | Alert Name | Threat | MITRE ID |
|---|---|---|---|
| 1 | SSH Brute Force | Credential brute force on Ubuntu | T1110 |
| 2 | New Administrator Account | Backdoor user with admin privileges | T1136 |
| 3 | Suspicious Process Execution | LOLBin / encoded PowerShell | T1059.001 |
| 4 | Unusual Outbound Connection | C2 beaconing, data exfiltration | T1071 |
| 5 | New Scheduled Task | Persistence via scheduled task | T1053.005 |

---

## Expected Deliverables

- [ ] Working Splunk dashboard with all 5 panels populated with data
- [ ] All 5 detection alerts created in Splunk and triggered by simulator
- [ ] Screenshots of each alert firing
- [ ] Completed SOC runbook (`runbooks/soc-runbook.md`)
- [ ] Architecture diagram reviewed and annotated
- [ ] Log collection verified from both Windows and Ubuntu

---

## Common Troubleshooting

| Problem | Solution |
|---|---|
| Splunk UF not sending data | Check `$SPLUNK_HOME/var/log/splunk/splunkd.log`; verify `outputs.conf` server address |
| Sysmon not installed | Run PowerShell as Administrator; check signature: `Get-AuthenticodeSignature Sysmon64.exe` |
| No events in Splunk | Check index name in `inputs.conf` matches Splunk search; check firewall port 9997 |
| Attack simulator fails | Run as root (`sudo`); verify target IP; check SSH is running on Ubuntu |
| Dashboard shows "No results" | Check time range set to All Time; verify index names match your Splunk setup |

---

## References

- [Splunk Universal Forwarder Docs](https://docs.splunk.com/Documentation/Forwarder)
- [SwiftOnSecurity Sysmon Config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Splunk Security Essentials](https://splunkbase.splunk.com/app/3435)
- [MITRE ATT&CK](https://attack.mitre.org)
- [SANS Blue Team Operations](https://www.sans.org/cyber-security-courses/security-operations-center/)

---

*MarkKings Group LLC | By Akam Dasi | Project 10 — Security Monitoring Dashboard (Capstone)*
