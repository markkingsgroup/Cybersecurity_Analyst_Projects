# Attacker Activity Timeline

> **MarkKings Group LLC | By Akam Dasi**
> Project 07 — Incident Response Simulation

---

## Incident Reference

| Field | Value |
|---|---|
| **Incident ID** | IR-07-[YYYYMMDD]-[###] |
| **Analyst** | Akam Dasi |
| **Timeline Created** | [YYYY-MM-DD] |
| **Affected Host** | [HOSTNAME / IP] |

---

## Timeline Overview

| Phase | Time | Description |
|---|---|---|
| First Activity | [YYYY-MM-DD HH:MM:SS] | Earliest known attacker action |
| Initial Compromise | [YYYY-MM-DD HH:MM:SS] | How attacker gained access |
| Persistence Established | [YYYY-MM-DD HH:MM:SS] | Persistence mechanism created |
| C2 Communication | [YYYY-MM-DD HH:MM:SS] | Outbound connection to C2 |
| Detection | [YYYY-MM-DD HH:MM:SS] | SIEM alert triggered |
| Containment | [YYYY-MM-DD HH:MM:SS] | System isolated |
| **Total Dwell Time** | **[X hours/days]** | First activity to containment |

---

## Detailed Event Timeline

| # | Timestamp | Event | Source | Event ID | ATT&CK Technique | Evidence |
|---|---|---|---|---|---|---|
| 1 | [YYYY-MM-DD HH:MM:SS] | | | | | |
| 2 | [YYYY-MM-DD HH:MM:SS] | Initial access — [method] | Sysmon | EID 3 | T1190 | Screenshot |
| 3 | [YYYY-MM-DD HH:MM:SS] | Process executed: [name] | Sysmon | EID 1 | T1059.001 | Event log |
| 4 | [YYYY-MM-DD HH:MM:SS] | Outbound connection to [IP:port] | Sysmon | EID 3 | T1071 | netstat |
| 5 | [YYYY-MM-DD HH:MM:SS] | Scheduled task created: [name] | Security Log | 4698 | T1053.005 | Event log |
| 6 | [YYYY-MM-DD HH:MM:SS] | Registry Run key added | Sysmon | EID 13 | T1547.001 | Registry |
| 7 | [YYYY-MM-DD HH:MM:SS] | File dropped: [path] | Sysmon | EID 11 | T1105 | Sysmon log |
| 8 | [YYYY-MM-DD HH:MM:SS] | SIEM alert triggered | Splunk | — | — | Alert log |
| 9 | [YYYY-MM-DD HH:MM:SS] | Analyst triage begins | Analyst | — | — | Analyst notes |
| 10 | [YYYY-MM-DD HH:MM:SS] | True positive confirmed | triage.ps1 | — | — | Triage report |
| 11 | [YYYY-MM-DD HH:MM:SS] | System isolated | Network change | — | — | Firewall rule |
| 12 | [YYYY-MM-DD HH:MM:SS] | Persistence removed | Analyst | — | — | Eradication log |
| 13 | [YYYY-MM-DD HH:MM:SS] | System restored | Snapshot | — | — | Recovery notes |

---

## Attack Flow Diagram (Text)

```
[Initial Attack Vector]
         |
         v
[Attacker Access Gained]
         |
         v
[Malicious Process Executed] ──> [C2 Communication Established]
         |                                    |
         v                                    v
[Persistence Created]                [Data Staged / Exfiltrated?]
  - Scheduled Task                           |
  - Registry Run Key                         v
         |                           [Lateral Movement Attempted?]
         v                                   
[SIEM Alert Triggered]
         |
         v
[IR Response Activated]
  - Triage (X min)
  - Containment (X min)
  - Eradication (X min)
  - Recovery (X min)
```

---

## MITRE ATT&CK Mapping

| # | Tactic | Technique | Sub-Technique | ID | Evidence |
|---|---|---|---|---|---|
| 1 | Initial Access | [How attacker got in] | | T1[###] | |
| 2 | Execution | Command and Scripting Interpreter | PowerShell | T1059.001 | Sysmon EID 1 |
| 3 | Persistence | Scheduled Task | | T1053.005 | Security EID 4698 |
| 4 | Persistence | Registry Run Keys | | T1547.001 | Sysmon EID 13 |
| 5 | Command & Control | Application Layer Protocol | | T1071 | Sysmon EID 3 |
| 6 | Defense Evasion | Masquerading | | T1036 | Process analysis |

---

*MarkKings Group LLC | By Akam Dasi | Project 07 — Attacker Timeline Template*
