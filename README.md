# Cybersecurity & AI Security Projects — Beginner to Advanced

> **MarkKings Group LLC | By Akam Dasi**

A comprehensive, hands-on cybersecurity project portfolio covering network analysis, system hardening, web application testing, SIEM operations, incident response, threat hunting, AI security, and SOC buildout. Each project is self-contained with full setup guides, scripts, and solution templates.

---

## Author

| Field | Detail |
|---|---|
| **Author** | Akam Dasi |
| **Organization** | MarkKings Group LLC |
| **Role** | Senior Cybersecurity Engineer |
| **Contact** | markkingsgroup@gmail.com |

---

## Project Overview

| # | Project | Difficulty | Est. Time | Key Tools |
|---|---------|-----------|-----------|-----------|
| 01 | [Network Traffic Capture and Protocol Analysis](./project-01-network-traffic-analysis/) | ★ Beginner | 2–3 hrs | Wireshark, Kali Linux |
| 02 | [Linux System Hardening Audit](./project-02-linux-hardening-audit/) | ★ Beginner | 2–4 hrs | Ubuntu CLI, Bash |
| 03 | [Web Application Vulnerability Assessment](./project-03-web-app-vulnerability-assessment/) | ★★ Intermediate | 4–6 hrs | Burp Suite, DVWA, Kali |
| 04 | [SIEM Log Analysis and Alert Tuning](./project-04-siem-log-analysis/) | ★★ Intermediate | 4–6 hrs | Splunk, BOTS Dataset |
| 05 | [Phishing Email Analysis and IOC Extraction](./project-05-phishing-email-analysis/) | ★★ Intermediate | 3–5 hrs | VirusTotal, URLScan.io, Python |
| 06 | [Home Lab Penetration Test (End-to-End)](./project-06-home-lab-penetration-test/) | ★★★ Advanced | 8–12 hrs | Nmap, Metasploit, Metasploitable 2 |
| 07 | [Incident Response Simulation](./project-07-incident-response-simulation/) | ★★★ Advanced | 6–10 hrs | Splunk, Sysmon, Windows Event Viewer |
| 08 | [Threat Hunting Exercise](./project-08-threat-hunting-exercise/) | ★★★ Advanced | 5–8 hrs | OSQuery, Splunk, MITRE ATT&CK |
| 09 | [AI Prompt Injection Attack Lab](./project-09-ai-prompt-injection-lab/) | ★★ Intermediate | 3–5 hrs | Ollama, Python, LLM API |
| 10 | [Security Monitoring Dashboard (Capstone)](./project-10-security-monitoring-dashboard/) | ★★★ Advanced | 10–15 hrs | Splunk, Sysmon, Kali, UF |

---

## How to Use This Repo

1. **Start with Project 01** if you are new to cybersecurity labs. Projects are ordered from beginner to advanced.
2. **Read the README** inside each project folder before starting — it contains all prerequisites, VM configuration instructions, and step-by-step guidance.
3. **Use the provided scripts** to automate setup and collection tasks. Read each script before running.
4. **Reference the `solutions/` folder** only after completing each step yourself — solution templates are provided as professional reference models, not answer keys to copy.
5. **Build a portfolio**: Each project produces a deliverable (report, dashboard, script set) that you can add to a GitHub portfolio or resume.

---

## Prerequisites (Applies to All Projects)

### Hardware
- At least **8 GB RAM** (16 GB recommended for multi-VM labs)
- At least **100 GB free disk space**
- 64-bit CPU with virtualization enabled (check BIOS: Intel VT-x / AMD-V)

### Software to Install Before Starting

| Software | Purpose | Download |
|---|---|---|
| VirtualBox 7.x | VM hypervisor | https://www.virtualbox.org/wiki/Downloads |
| Kali Linux OVA | Attacker/analyst VM | https://www.kali.org/get-kali/#kali-virtual-machines |
| Ubuntu Server 22.04 LTS | Target Linux VM | https://ubuntu.com/download/server |
| Metasploitable 2 | Vulnerable target VM | https://sourceforge.net/projects/metasploitable/ |
| Splunk Enterprise (Trial) | SIEM | https://www.splunk.com/en_us/download.html |
| Python 3.10+ | Scripting | https://www.python.org/downloads/ |
| Git | Version control | https://git-scm.com/downloads |

### Knowledge Prerequisites
- Basic Linux command line (navigate, read files, manage services)
- Basic networking concepts (TCP/IP, DNS, HTTP)
- Basic understanding of what a firewall and antivirus do

---

## Difficulty Key

| Symbol | Level | Recommended For |
|---|---|---|
| ★ | Beginner | No prior security lab experience required |
| ★★ | Intermediate | Comfortable with Linux CLI and basic networking |
| ★★★ | Advanced | Understand attack/defense concepts, prior lab experience |

---

## Safety Disclaimer

> **IMPORTANT — READ BEFORE PROCEEDING**

All projects in this repository are designed exclusively for **controlled lab environments** using virtual machines you own. You must **never** run these tools, scripts, or attack simulations against:
- Any system you do not own or have explicit written authorization to test
- Any production or live network
- Any cloud resource without proper authorization

Unauthorized use of these techniques may violate the **Computer Fraud and Abuse Act (CFAA)**, **GDPR**, and other applicable laws. MarkKings Group LLC and Akam Dasi assume no liability for misuse.

---

## License

MIT License

Copyright (c) 2025 MarkKings Group LLC — Akam Dasi

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files, to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED.

---

*MarkKings Group LLC | By Akam Dasi | Cybersecurity & AI Security Project Series*
