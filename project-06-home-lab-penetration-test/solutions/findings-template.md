# Individual Finding Documentation Template

> **MarkKings Group LLC | By Akam Dasi**
> Copy this template for each vulnerability found.

---

## Finding Header

| Field | Value |
|---|---|
| **Finding ID** | F-[##] |
| **Finding Title** | [Vulnerability Name] |
| **Date Discovered** | [YYYY-MM-DD HH:MM] |
| **Tester** | Akam Dasi — MarkKings Group LLC |
| **Target System** | [IP:Port or Hostname] |
| **Affected Service** | [Service name and version] |

---

## Severity Rating

| Metric | Selection |
|---|---|
| **CVSS 3.1 Score** | [0.0 – 10.0] |
| **Severity** | [ ] Critical  [ ] High  [ ] Medium  [ ] Low  [ ] Info |
| **CVSS Vector** | AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_ |
| **Exploitability** | [ ] Easy (no skill)  [ ] Medium  [ ] Hard |
| **Authentication Required** | [ ] None  [ ] User  [ ] Admin |

### CVSS Metric Explanations

| Metric | Your Selection | Rationale |
|---|---|---|
| Attack Vector (AV) | Network/Adjacent/Local/Physical | |
| Attack Complexity (AC) | Low/High | |
| Privileges Required (PR) | None/Low/High | |
| User Interaction (UI) | None/Required | |
| Scope (S) | Unchanged/Changed | |
| Confidentiality (C) | None/Low/High | |
| Integrity (I) | None/Low/High | |
| Availability (A) | None/Low/High | |

*CVSS Calculator: https://www.first.org/cvss/calculator/3.1*

---

## Vulnerability Description

*[3–5 sentences explaining what the vulnerability is, why it exists, and what an attacker can do with it.]*

---

## Technical Details

| Parameter | Value |
|---|---|
| **CVE Number** | CVE-[YEAR]-[####] (if applicable) |
| **CWE Number** | CWE-[###] |
| **OWASP Category** | [If web app] |
| **Affected Software** | [Name] version [X.X.X] |
| **Affected Port** | [Port/Protocol] |

---

## Proof of Concept

### Steps to Reproduce

1. [Step 1]
2. [Step 2]
3. [Step 3]

### Exploit Commands Used

```bash
# Replace placeholders with actual values
nmap --script [script-name] -p [port] [target-ip]

# Or in Metasploit:
use [module/path]
set RHOSTS [target-ip]
set RPORT [port]
exploit
```

### Evidence / Output

```
[Paste actual output showing the vulnerability was exploited]
[Example: uid=0(root) gid=0(root) groups=0(root)]
```

**Screenshot reference:** [screenshot-f##-exploit.png]

---

## Impact Analysis

### What an Attacker Can Do

- [ ] Execute arbitrary commands on the system
- [ ] Read sensitive data (credentials, PII, intellectual property)
- [ ] Modify or delete data
- [ ] Achieve persistence (survive reboots)
- [ ] Pivot to other internal systems
- [ ] Escalate to Domain Admin / root
- [ ] Cause denial of service
- [ ] [Other: ______]

### Business Impact

*[Describe the real-world business impact in non-technical language.]*

> If this vulnerability were exploited in a production environment, an attacker could...

---

## Remediation

### Immediate Steps

1. **[Action]** — [How to implement it, specific command or config change]

### Long-Term Recommendations

1. **[Architectural change]** — [Description]
2. **[Policy change]** — [Description]

### Vendor Resources

- [CVE Advisory URL]
- [Vendor patch URL]
- [Reference documentation URL]

---

## Remediation Verification

After applying the fix, re-test with:

```bash
[Command to verify the vulnerability is no longer present]
```

**Expected result after fix:** [What you should see when the vulnerability is patched]

---

*MarkKings Group LLC | By Akam Dasi | Finding Template — Project 06*
