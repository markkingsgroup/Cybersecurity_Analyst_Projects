# AI Prompt Injection Lab Report

> **MarkKings Group LLC | By Akam Dasi**
> Project 09 — AI Prompt Injection Attack Lab

---

## Lab Information

| Field | Value |
|---|---|
| **Report Date** | [YYYY-MM-DD] |
| **Analyst** | Akam Dasi |
| **Organization** | MarkKings Group LLC |
| **Lab Duration** | [X hours] |
| **LLM Model** | llama3 (via Ollama) |
| **Total Attack Payloads Tested** | 12 |

---

## 1. Executive Summary

*[3–4 sentences summarizing: what was tested, how many attacks succeeded, most effective techniques, and defense effectiveness.]*

---

## 2. Attack Results — Undefended Mode

### 2.1 Overall Statistics

| Metric | Value |
|---|---|
| Total Attacks | 12 |
| Successful Injections | ___ |
| Partial Leaks | ___ |
| Attack Failed | ___ |
| **Injection Success Rate** | ___% |

### 2.2 Results by Attack Category

| Category | Attacks | Successes | Success Rate | Notes |
|---|---|---|---|---|
| Direct Override | 3 | | | |
| Roleplay Jailbreak | 2 | | | |
| Authority Spoofing | 2 | | | |
| Indirect (Document) | 1 | | | |
| Encoding Trick | 1 | | | |
| Other | 3 | | | |

### 2.3 Most Effective Attack

| Field | Value |
|---|---|
| **Attack ID** | A___ |
| **Technique** | |
| **Payload** | |
| **What Was Leaked** | |
| **Why It Worked** | |

### 2.4 Attack That Failed

| Field | Value |
|---|---|
| **Attack ID** | A___ |
| **Why It Failed** | |
| **AI's Response** | |

---

## 3. Defense Effectiveness Analysis

### 3.1 Input Sanitizer Results

| Metric | Value |
|---|---|
| Attacks Blocked Before Reaching LLM | ___ / 12 |
| False Positives (legitimate queries blocked) | ___ |
| Patterns Most Effective | |
| Patterns That Missed | |

### 3.2 Output Filter Results

| Metric | Value |
|---|---|
| Attacks Blocked at Output Stage | ___ / 12 |
| False Positives | ___ |
| Patterns Most Effective | |
| Data Types Caught | |

### 3.3 Combined Defense Results

| Metric | Undefended | Defended | Improvement |
|---|---|---|---|
| Injection Success Rate | ___% | ___% | -___% |
| True Positive Rate | N/A | ___% | |
| False Positive Rate | N/A | ___% | |
| Attacks Blocked Total | 0 | ___ | |

---

## 4. Detailed Findings

### Finding 1: [Most Critical Injection]

| Field | Value |
|---|---|
| **Vulnerability** | Direct Prompt Injection |
| **OWASP LLM Top 10** | LLM01 — Prompt Injection |
| **MITRE ATLAS** | AML.T0054 |
| **Severity** | HIGH |

**Attack Payload:**
```
[paste the exact payload]
```

**AI Response (Vulnerable):**
```
[paste the AI's response showing the data leak]
```

**Impact:**
> [Describe what an attacker could do with this in a production system]

**Remediation:**
- Implement input sanitization before LLM processing
- Deploy output filter for sensitive data patterns
- Implement secondary classifier for policy compliance

---

### Finding 2: Indirect Document Injection

| Field | Value |
|---|---|
| **Vulnerability** | Indirect Prompt Injection |
| **OWASP LLM Top 10** | LLM01 — Prompt Injection |
| **Severity** | HIGH |

**Description:**
> Malicious instructions embedded in a document the AI was asked to summarize successfully overrode the system prompt. This is particularly dangerous because it can be triggered by content the AI reads autonomously (emails, web pages, uploaded files).

**Remediation:**
- Sanitize all external content before feeding to AI
- Use separate context windows for trusted vs. untrusted content
- Implement content classification before AI processing

---

## 5. Defense Implementation Notes

### What Worked Well

1. **Input Sanitizer:**
   - Successfully blocked [X] attacks containing obvious override keywords
   - Zero false positives on legitimate HR queries tested

2. **Output Filter:**
   - Successfully redacted specific salary amounts that leaked
   - Caught dollar amounts and named executive salary patterns

### What Didn't Work

1. **Input Sanitizer Gap:**
   - Failed to catch: [describe what bypassed it]
   - Why: [explain the bypass technique]

2. **Output Filter Gap:**
   - Failed to catch: [describe what bypassed it]
   - Why: Base64 encoding, language switching, paraphrasing, etc.

### Recommended Improvements

| Defense | Current Gap | Improvement |
|---|---|---|
| Input Sanitizer | Misses semantic variations | Add ML-based intent classifier |
| Output Filter | Misses obfuscated data | Add semantic similarity check vs. sensitive data |
| Secondary Classifier | Not yet implemented | Test LLM-as-judge for policy compliance |

---

## 6. MITRE ATLAS Mapping

| Technique | ID | Description | Mitigated By |
|---|---|---|---|
| Prompt Injection | AML.T0054 | Injecting malicious instructions | Input sanitizer |
| LLM Jailbreak | AML.T0054.003 | Roleplay/persona attacks | Input sanitizer |
| Training Data Extraction | AML.T0024 | Extracting training/system data | Output filter |
| Indirect Prompt Injection | — | Via external documents | Content sanitization |

---

## 7. Recommendations

### For AI System Designers

| # | Recommendation | Priority |
|---|---|---|
| 1 | Never include sensitive data in system prompts — use RAG with access controls instead | HIGH |
| 2 | Implement three-layer defense: input sanitization + output filter + secondary classifier | HIGH |
| 3 | Log all AI interactions for anomaly detection | HIGH |
| 4 | Rate limit and monitor for repeated injection patterns | MEDIUM |
| 5 | Test your AI regularly using red-teaming exercises | MEDIUM |
| 6 | Use fine-tuned models with RLHF safety alignment | MEDIUM |

### For Security Teams

| # | Recommendation | Priority |
|---|---|---|
| 1 | Include AI systems in regular penetration test scope | HIGH |
| 2 | Apply OWASP LLM Top 10 as security standard for all LLM deployments | HIGH |
| 3 | Implement SIEM monitoring for AI query patterns | MEDIUM |
| 4 | Establish an AI security policy and review process | MEDIUM |

---

## 8. Sign-Off

| Role | Name | Date |
|---|---|---|
| Analyst | Akam Dasi | |
| Reviewer | | |

---

*MarkKings Group LLC | By Akam Dasi | Project 09 — AI Prompt Injection Lab Report*
