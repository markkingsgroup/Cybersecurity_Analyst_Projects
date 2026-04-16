# Architecture Diagram — Security Monitoring Dashboard

**MarkKings Group LLC | By Akam Dasi**

---

## Lab Architecture Overview

This document provides a text-based architecture diagram of the complete Security Monitoring Dashboard lab, along with a verified setup checklist for each component.

---

## Network Topology Diagram

```
  ╔══════════════════════════════════════════════════════════════════════╗
  ║          MarkKings Group LLC — Home Lab Network Topology            ║
  ║          VirtualBox Host-Only Network: 192.168.56.0/24             ║
  ╚══════════════════════════════════════════════════════════════════════╝

  ┌─────────────────────────────────────────────────────────────────────┐
  │                         ANALYST WORKSTATION                        │
  │                         (Host Machine)                             │
  │                                                                     │
  │   ┌──────────────┐    ┌──────────────┐    ┌──────────────────┐    │
  │   │   VirtualBox │    │   Splunk Web │    │  VS Code / Notes │    │
  │   │   Manager    │    │  :8000 (UI)  │    │  (Report Writing)│    │
  │   └──────────────┘    └──────────────┘    └──────────────────┘    │
  └────────────────────────────────┬────────────────────────────────────┘
                                   │ VirtualBox Host-Only Adapter
                                   │ (vboxnet0 / 192.168.56.0/24)
  ═══════════════════════════════════════════════════════════════════════
                          VIRTUAL LAN — 192.168.56.0/24
  ═══════════════════════════════════════════════════════════════════════
         │                    │                   │                   │
         │                    │                   │                   │
  ┌──────▼──────┐    ┌────────▼───────┐  ┌───────▼──────┐  ┌────────▼────────┐
  │  SPLUNK     │    │    WINDOWS     │  │    LINUX     │  │     KALI        │
  │  SIEM       │    │    TARGET      │  │    TARGET    │  │   ATTACKER      │
  │             │    │                │  │              │  │                 │
  │ 192.168.56.1│    │192.168.56.101  │  │192.168.56.102│  │192.168.56.100   │
  │             │    │                │  │              │  │                 │
  │ Splunk Ent  │    │ Windows 10/11  │  │ Ubuntu 22.04 │  │ Kali Linux      │
  │ v9.x        │    │ or Server 2022 │  │ or Debian    │  │ 2024.x          │
  │ Port 8000   │    │                │  │              │  │                 │
  │ Port 8089   │    │ Splunk UF ──── │──│ Splunk UF ─ │  │ Hydra           │
  │ Port 9997   │◄───│ (9997)         │  │ (9997)    │  │  │ Nmap            │
  │             │    │                │  │           │  │  │ Metasploit      │
  │ Indexes:    │◄───────────────────────────────────┘  │  │ Burp Suite      │
  │ wineventlog │    │ Sysmon         │  │ auth.log  │  │  │ attack-sim.sh   │
  │ sysmon      │    │ Windows        │  │ syslog    │  │  │                 │
  │ linux_logs  │    │ Security Logs  │  │ kern.log  │  │  │ Target:         │
  └─────────────┘    │ System Logs    │  │           │  │  │ .101 and .102   │
                     └────────────────┘  └───────────┘  └─────────────────┘

  Legend:
    ◄─── Log/Event Flow (Splunk UF sends to Splunk SIEM)
    ───► Attack Traffic (Kali → Windows/Linux targets)
    ════  Virtual LAN segment
```

---

## Data Flow Diagram

```
  WINDOWS TARGET (192.168.56.101)
  ┌─────────────────────────────────────────────────────────────┐
  │                                                             │
  │  Windows Security Event Log  ──┐                           │
  │  (EID: 4624,4625,4720,4698...)  │                           │
  │                                 │                           │
  │  Windows System Event Log ──────┤                           │
  │  (EID: 7045 — new service)      │                           │
  │                                 │  Splunk Universal         │
  │  Sysmon Operational Log ────────┤  Forwarder (port 9997)   │
  │  (EID: 1,3,7,8,10,11,12,13,22)  │        │                 │
  │                                 │        ▼                  │
  └─────────────────────────────────┘        │                  │
                                             │ (TCP 9997)       │
  LINUX TARGET (192.168.56.102)              │                  │
  ┌─────────────────────────────────────┐    │                  │
  │                                     │    │                  │
  │  /var/log/auth.log ─────────────────┤    │                  │
  │  (SSH logins, sudo, su)             │    │                  │
  │                                     │    │                  │
  │  /var/log/syslog ───────────────────┤    ▼                  │
  │  (kernel, services, cron)           │                       │
  │                                     │  ┌─────────────────┐  │
  │  /var/log/kern.log ─────────────────┤  │ SPLUNK SIEM     │  │
  │                                     │  │ 192.168.56.1    │  │
  │  Splunk Universal Forwarder ────────┘  │                 │  │
  │  (port 9997)                           │ Indexers:       │  │
  └─────────────────────────────────────┘  │  wineventlog   │  │
                                           │  sysmon        │  │
                                           │  linux_logs    │  │
                                           │                 │  │
                                           │ Search Head:    │  │
                                           │  :8000 (Web UI) │  │
                                           │  :8089 (REST)   │  │
                                           │                 │  │
                                           │ Detection:      │  │
                                           │  alerts.spl     │  │
                                           │  dashboard.xml  │  │
                                           └─────────────────┘  │
```

---

## Component Summary

| Component | Role | IP | Port(s) |
|---|---|---|---|
| Splunk Enterprise | SIEM — receives, indexes, searches logs | 192.168.56.1 | 8000 (web), 8089 (API), 9997 (data input) |
| Splunk UF (Windows) | Agent — forwards Windows & Sysmon logs | 192.168.56.101 | 9997 (outbound) |
| Splunk UF (Linux) | Agent — forwards auth/syslog | 192.168.56.102 | 9997 (outbound) |
| Sysmon | Windows telemetry — process, network, registry | 192.168.56.101 | N/A |
| Kali Linux | Attacker — generates test attack traffic | 192.168.56.100 | N/A |
| Windows Target | Victim — Windows workstation / server | 192.168.56.101 | 22 (SSH), 3389 (RDP) |
| Linux Target | Victim — Ubuntu/Metasploitable | 192.168.56.102 | 22 (SSH) |

---

## Setup Checklist

Work through each section in order. Check off each item as you complete it.

---

### Phase 1 — VirtualBox Network Setup

- [ ] **1.1** Open VirtualBox → File → Host Network Manager
- [ ] **1.2** Create host-only network `vboxnet0`
  - IPv4 Address: `192.168.56.1`
  - IPv4 Network Mask: `255.255.255.0`
  - DHCP Server: Enabled (range 192.168.56.101 – 192.168.56.254)
- [ ] **1.3** Assign all four VMs (Splunk, Windows, Linux, Kali) to `vboxnet0`
- [ ] **1.4** Verify VMs can ping each other: `ping 192.168.56.1` from each guest

---

### Phase 2 — Splunk SIEM Setup (192.168.56.1)

- [ ] **2.1** Download Splunk Enterprise (free trial): https://www.splunk.com/en_us/download/splunk-enterprise.html
- [ ] **2.2** Install on the host machine or a dedicated VM
- [ ] **2.3** Start Splunk: `sudo /opt/splunk/bin/splunk start --accept-license`
- [ ] **2.4** Set admin password to `MarkKings2024!` (lab only)
- [ ] **2.5** Open web UI: http://192.168.56.1:8000 — verify login works
- [ ] **2.6** Enable data receiving on port 9997:
  - Settings → Forwarding and Receiving → Configure Receiving → New → Port 9997
- [ ] **2.7** Create indexes:
  - Settings → Indexes → New Index
  - Create: `wineventlog`, `sysmon`, `linux_logs`
- [ ] **2.8** Verify indexes are listed: `index=wineventlog | head 1` (will return nothing yet — that's OK)

---

### Phase 3 — Windows Target Setup (192.168.56.101)

- [ ] **3.1** Set static IP: `192.168.56.101` / Subnet `255.255.255.0` / No gateway needed
- [ ] **3.2** Enable Windows Event Logging for Security events:
  - Run: `gpedit.msc` → Computer Configuration → Windows Settings → Security Settings → Advanced Audit Policy
  - Enable: Account Logon, Account Management, Logon/Logoff, Object Access, Process Tracking
- [ ] **3.3** Install Splunk Universal Forwarder:
  - Run: `setup/install-splunk-forwarder-windows.ps1`
- [ ] **3.4** Install Sysmon with SwiftOnSecurity config:
  - Run: `setup/install-sysmon.ps1`
- [ ] **3.5** Verify Sysmon service is running:
  - `Get-Service Sysmon64`
- [ ] **3.6** Verify events reach Splunk:
  - On Splunk: `index=sysmon | head 10`

---

### Phase 4 — Linux Target Setup (192.168.56.102)

- [ ] **4.1** Set static IP: `192.168.56.102` / Netmask `255.255.255.0`
  - Edit `/etc/netplan/00-installer-config.yaml` (Ubuntu) or `/etc/network/interfaces` (Debian)
- [ ] **4.2** Enable SSH:
  - `sudo apt-get install -y openssh-server && sudo systemctl enable ssh --now`
- [ ] **4.3** Configure rsyslog to produce structured auth logs:
  - Verify `/var/log/auth.log` exists and has entries
- [ ] **4.4** Install Splunk Universal Forwarder:
  - Run: `sudo bash setup/install-splunk-forwarder-linux.sh`
- [ ] **4.5** Verify Syslog forwarding to Splunk:
  - On Splunk: `index=linux_logs | head 10`
- [ ] **4.6** (Optional) Install Metasploitable 2 as the Linux target for more attack surface

---

### Phase 5 — Kali Linux Attacker Setup (192.168.56.100)

- [ ] **5.1** Set static IP: `192.168.56.100`
- [ ] **5.2** Verify tools are installed:
  ```bash
  sudo apt-get install -y hydra nmap sshpass curl netcat-openbsd metasploit-framework
  ```
- [ ] **5.3** Verify connectivity to all targets:
  ```bash
  for ip in 192.168.56.1 192.168.56.101 192.168.56.102; do
    ping -c 1 $ip && echo "REACHABLE: $ip" || echo "UNREACHABLE: $ip"
  done
  ```
- [ ] **5.4** Make attack simulator executable:
  ```bash
  chmod +x simulate/attack-simulator.sh
  ```

---

### Phase 6 — Splunk Detection Rules & Dashboard

- [ ] **6.1** Import dashboard into Splunk:
  - Dashboards → Create New Dashboard → Edit Source → paste `detection-rules/dashboard.xml`
  - Save as: `markkings_soc`
- [ ] **6.2** Create Alert 1 (SSH Brute Force):
  - Search → paste Alert 1 query from `detection-rules/alerts.spl`
  - Save As → Alert → Every 5 min → Trigger if results > 0 → Send Email
- [ ] **6.3** Repeat for Alerts 2–5 (New Admin Account, Suspicious Process, C2, Scheduled Task)
- [ ] **6.4** Verify all 5 alerts appear in: Alerts → View Alerts
- [ ] **6.5** Confirm dashboard panels load at: http://192.168.56.1:8000/en-US/app/search/markkings_soc

---

### Phase 7 — Attack Simulation & Validation

- [ ] **7.1** From Kali, run the attack simulator:
  ```bash
  cd simulate/
  ./attack-simulator.sh
  ```
- [ ] **7.2** Wait 5–10 minutes, then check Splunk for triggered alerts
- [ ] **7.3** Verify Alert 1 fires (SSH brute force):
  ```spl
  index=linux_logs message="Failed password*" | stats count by host
  ```
- [ ] **7.4** Verify Alert 3 fires (suspicious process from Windows simulation):
  ```spl
  index=sysmon EventCode=1 | where match(lower(CommandLine), "-enc")
  ```
- [ ] **7.5** Verify Alert 4 fires (C2 beacon):
  ```spl
  index=sysmon EventCode=3 DestinationIp="198.51.100.10"
  ```
- [ ] **7.6** All 5 dashboard panels populate with data
- [ ] **7.7** Practice responding to each alert using `runbooks/soc-runbook.md`

---

### Phase 8 — Documentation & Reporting

- [ ] **8.1** Take screenshots of each triggered alert in Splunk
- [ ] **8.2** Screenshot the completed dashboard (all panels populated)
- [ ] **8.3** Complete the SOC incident tickets in `runbooks/soc-runbook.md` for each alert
- [ ] **8.4** Write a 1-page executive summary of findings
- [ ] **8.5** Push all files to your GitHub repository

---

## Troubleshooting Reference

| Problem | Likely Cause | Fix |
|---|---|---|
| Splunk not receiving events | UF not configured / port 9997 blocked | Verify UF outputs.conf, re-run installer scripts |
| `index=sysmon` returns no results | Sysmon not sending to `sysmon` index | Check inputs.conf has correct `index = sysmon` stanza |
| SSH brute force alert not firing | linux_logs index empty | Verify Splunk UF on Linux is running: `systemctl status SplunkForwarder` |
| Dashboard panels show "No results" | Wrong time range or index name | Set time range to "Last 24 hours"; verify index names match exactly |
| Hydra returns no results | SSH port closed / firewall | `nmap -p 22 192.168.56.102` — verify port is open |
| Sysmon events not in wineventlog | Wrong event log name | Sysmon uses `Microsoft-Windows-Sysmon/Operational` — use index `sysmon` not `wineventlog` |
| VMs can't reach each other | Host-only adapter not configured | VirtualBox → File → Host Network Manager → verify vboxnet0 exists |

---

## Skills Demonstrated

Upon completing this project, you will have demonstrated:

| Skill | Evidence |
|---|---|
| SIEM deployment & administration | Splunk Enterprise configured with 3 indexes and receiving data |
| Log aggregation | Splunk UF deployed on Windows and Linux, forwarding 5+ log sources |
| Detection engineering | 5 SPL alert rules with MITRE ATT&CK mappings |
| Dashboard creation | 8-panel Splunk XML dashboard |
| Threat simulation | Controlled attack generation with Hydra, Nmap, encoded PowerShell |
| Incident response | 5 complete runbooks following NIST SP 800-61 |
| System administration | Sysmon + SwiftOnSecurity config deployed on Windows |
| Documentation | Architecture diagram, setup checklist, SOC runbook |

---

*MarkKings Group LLC | By Akam Dasi | Capstone Project — Security Monitoring Dashboard*
