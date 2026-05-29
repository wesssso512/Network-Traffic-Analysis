# Japanese Phishing Email Campaign Analysis
## How a "Chinese" Phishing Operation Turned Out to Be Vietnamese

**Period:** September 22 – October 6, 2025  
**Source:** [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/2025/10/06/index.html) — Brad Duncan exercise  
**Analyst:** Owais Boshnak

---

## 🎯 TL;DR

Analysis of **207 phishing emails** impersonating **39 major Japanese brands** revealed a **single coordinated threat actor** operating from **Vietnamese hosting infrastructure (AS45899 / VNPT)** while using **Chinese (.cn) domains** as an attribution-obfuscation layer.

### Key Numbers

| Metric | Value |
|--------|-------|
| Phishing emails analyzed | **207** |
| Brands impersonated | **39** |
| Unique sender IPs | **163** |
| Unique sender domains | **163** (100% .cn) |
| Unique phishing URL domains | **130** |
| Campaign duration | **15 days** |
| File attachments | **0** (link-based) |

---

## 🔑 Top Findings

### 🇻🇳 Finding #1: Geographic Deception
Despite all 163 sender domains using the Chinese `.cn` TLD, WHOIS lookups revealed the actual hosting infrastructure is in **Vietnam** (AS45899 VNPT-AS-VN). This represents textbook multi-jurisdictional attribution obfuscation.

### 🎭 Finding #2: Single Threat Actor
Pivot analysis revealed **22+ sender IPs were reused across multiple brand impersonations**, proving this is one coordinated campaign — not 39 separate attackers.

### ⏱️ Finding #3: "Fresh URL" Tradecraft
Phishing URLs were first-submitted to VirusTotal **1–3 days around the campaign launch**, with one Yodobashi URL detected by only **1 vendor** at send-time. This zero-day approach defeats reputation-based filtering.

### 🏷️ Finding #4: Algorithmic Sender Pattern
Sender domains follow a consistent pattern: `service.[4–6 random chars].cn`, suggesting bulk registration or DGA.

---

## 📊 Top 10 Impersonated Brands

| Rank | Brand | Sector | Count |
|------|-------|--------|-------|
| 1 | Sagawa Express | Shipping | 17 |
| 2 | Yodobashi.com | Retail | 15 |
| 3 | Pocket Card | Finance | 13 |
| 4 | Mastercard | Finance | 12 |
| 5 | eki-net | Travel | 11 |
| 6 | Visa Japan | Finance | 11 |
| 7 | JACCS | Finance | 10 |
| 8 | e-Tax | Government | 10 |
| 9 | Japan Post | Shipping | 9 |
| 10 | DHL Express | Shipping | 8 |

---

## 📂 Files in This Analysis

| File | Description |
|------|-------------|
| [`analysis.md`](./analysis.md) | Full analysis report (executive summary, methodology, all findings, MITRE mapping, recommendations) |
| [`iocs.csv`](./iocs.csv) | Indicators of Compromise (IPs, domains, URLs) |
| [`phishing-tracker.xlsx`](./phishing-tracker.xlsx) | Working Excel with pivot tables and analysis |
| [`screenshots/`](./screenshots/) | Supporting visualizations |

---

## 🛡️ MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|--------|-----------|-----|
| Resource Development | Acquire Infrastructure: Domains | T1583.001 |
| Resource Development | Acquire Infrastructure: VPS | T1583.003 |
| Resource Development | Establish Accounts: Email | T1585.002 |
| Initial Access | Phishing: Spearphishing Link | T1566.002 |
| Defense Evasion | Impersonation | T1656 |

---

## 🚀 Methodology Summary

1. Parsed and structured 207-email dataset in Excel
2. Generated three macro views (by company, date, IP)
3. Built pivot table: Sender IP × Impersonated Brand → discovered infrastructure reuse
4. Enriched IOCs via VirusTotal, WHOIS, AbuseIPDB
5. Identified tradecraft patterns: fresh URLs, geographic deception, algorithmic domains
6. Mapped findings to MITRE ATT&CK framework
7. Documented defensive recommendations across multiple control layers

See [`analysis.md`](./analysis.md) for complete methodology.

---

## ⚠️ Important Note

This analysis was performed on a **public training dataset** released by security researcher Brad Duncan for educational purposes. All IOCs are shared for defensive use only.

---

*Part of [Network Traffic & Phishing Campaign Analysis](../) — a self-directed threat analysis portfolio.*
