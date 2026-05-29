# Japanese Phishing Email Campaign Analysis
## Reference: malware-traffic-analysis.net | 2025-10-06

> **Analyst:** Owais Boshnak  
> **Analysis Period:** [27-may-2026] – [28-may-2026]  
> **Report Status:** Draft / Final  
> **Portfolio:** [https://owais-boshnak.com](https://owais-boshnak.com)

---

## 1. Executive Summary

> **For:** Non-technical readers (CISO, management)  
> **Length:** 3–5 sentences only
> ## VirusTotal bulk verification confirmed the IOC integrity at scale:
- 92.6% of sender IPs (151/163) flagged malicious by ≥1 security vendor
- 97.7% of phishing URL domains (127/130) confirmed malicious
- Infrastructure mapped to two distinct Vietnamese ASNs: 
  AS151873 (TOTHOST) and AS45899 (VNPT)
This report documents the analysis of a large-scale phishing campaign targeting Japanese consumers between **September 22, 2025 and October 6, 2025**. The campaign comprised **207 phishing emails impersonating 39 major Japanese brands**, including Sagawa Express, Yodobashi.com, Pocket Card, Mastercard, and others. Analysis of email metadata and infrastructure revealed evidence of a **single coordinated threat actor** operating from **Vietnamese hosting infrastructure (AS45899 / VNPT)** while using **Chinese top-level domains (.cn)** as an attribution-obfuscation layer. The campaign exclusively used **link-based delivery (no malicious attachments)** with **freshly-registered phishing URLs** designed to evade reputation-based detection. Defensive recommendations are provided in Section 8.

---

## 2. Campaign Overview

| Metric | Value |
|--------|-------|
| **Total phishing emails** | 207 |
| **Campaign duration** | 15 days (2025-09-22 → 2025-10-06) |
| **Impersonated brands** | 39 unique Japanese companies |
| **Unique sender IPs** | 163 |
| **Unique sender domains** | 163 (100% under `.cn` TLD) |
| **Unique phishing URL domains** | 130 (100% under `.cn` TLD) |
| **Delivery mechanism** | Link-based (no attachments) |
| **Hosting ASN** | AS45899 (VNPT-AS-VN, Vietnam) |
| **Average emails per day** | ~13.8 (peak: 26 on 2025-10-02) |

### Top 10 Impersonated Brands

| Rank | Brand | Email Count | % of Campaign |
|------|-------|-------------|---------------|
| 1 | Sagawa Express Co., Ltd. | 17 | 8.2% |
| 2 | Yodobashi.com | 15 | 7.2% |
| 3 | Pocket Card | 13 | 6.3% |
| 4 | Mastercard | 12 | 5.8% |
| 5 | eki-net | 11 | 5.3% |
| 6 | Visa Japan | 11 | 5.3% |
| 7 | JACCS Co., Ltd. | 10 | 4.8% |
| 8 | e-Tax (National Tax) | 10 | 4.8% |
| 9 | Japan Post | 9 | 4.3% |
| 10 | DHL Express | 8 | 3.9% |

### Targeted Sectors

- **Logistics & Shipping**: Sagawa, Japan Post, DHL (urgent delivery lures)
- **Retail / E-commerce**: Yodobashi.com, Apple, Trip.com (account compromise lures)
- **Financial Services**: Pocket Card, Mastercard, Visa Japan, JACCS (suspension lures)
- **Government**: e-Tax / National Tax (authority lures)
- **Telecom / Utilities**: ANA Card, Tokyo Gas, Eki-net (billing lures)

---

## 3. Key Findings

### Finding #1: Single Threat Actor — Infrastructure Reuse

Pivot analysis of sender IPs against impersonated brands revealed that **22+ sender IPs were reused across multiple brand impersonation attempts**, indicating a single coordinated threat actor rather than 39 separate attackers.

**Notable examples:**

| Sender IP | Brands Impersonated | Email Count |
|-----------|---------------------|-------------|
| `161.248.31.122` | Pocket Card, Japan Post, Apple | 4 |
| `161.248.31.187` | Sagawa Express, Yodobashi, Apple | 3 |
| `161.248.31.179` | Viewcard, e-Tax, ETC Usage Inquiry | 3 |
| `161.248.31.127` | Viewcard, Japan Post, MasterCard | 3 |
| `160.191.52.58` | e-Tax (x2), JACCS | 3 |

The clustering within the `161.248.31.0/24` subnet further confirms a **shared infrastructure pool**.

**Significance:** Defenders should not approach this as 39 isolated phishing attempts but as **one coordinated campaign** with a unified blocking/detection strategy.

---

### Finding #2: Geographic Deception via TLD Mismatch

While **100% of sender and phishing domains used the `.cn` Chinese TLD**, WHOIS lookups on the sender IPs revealed that the actual hosting infrastructure resides in **Vietnam**, not China.

**Sample WHOIS data for `34.84.5.251` (Yodobashi email):**
- **IP Location:** Vietnam
- **Hosting:** Thu Dau Mot Tnu Service Consulting Company Limited
- **ASN:** 1- AS45899 (VNPT-AS-VN — VNPT Corporation, Vietnam)
           2- AS151873 TOTHOST
- **Registered:** August 28, 2009

**Significance:** This is a textbook **attribution-obfuscation tradecraft**. The attacker uses `.cn` domains (cheap registration, less scrutiny for Japanese-language phishing) while operating from a separate jurisdiction (Vietnam). This complicates:
- Law enforcement coordination
- ISP-level takedown requests
- Geographic-based blocking decisions

---

### Finding #3: "Fresh URL" Tradecraft (Zero-Day Phishing)

VirusTotal analysis of phishing URLs revealed that **most URLs were first submitted to VT within 1–3 days of the campaign launch**, indicating systematic use of freshly-registered domains to evade reputation-based filtering.

| Brand | URL | VT Detections | First VT Submission | vs Email Date |
|-------|-----|--------------|---------------------|---------------|
| Pocket Card | `removeacle.slwendk.cn` | 8 phishing | 3 days BEFORE | Prepared in advance |
| Sagawa Express | `service.ndupes.cn` | 4 malicious | 1 day BEFORE | Very fresh |
| Yodobashi.com | `fumious.umfqrit.cn` | 1 phishing, 2 spam | 2 days AFTER | Zero-day at launch |

**Significance:** At the moment the Yodobashi email was sent, **zero AV/EDR/email-gateway vendors flagged the URL**. This defeats reputation-based blocking entirely, leaving only:
- Content-based detection (HTML pattern matching)
- User awareness training
- DNS-level newly-registered-domain filtering

---

### Finding #4: Sender Domain Pattern — `service.*.cn`

A majority of sender domains follow the pattern `service.[random].cn`, with the `service` prefix intended to evoke legitimacy ("service notifications" from a real company).

**Examples:**
- `service.izcv.cn`
- `service.hhctw.cn`
- `service.aqxmw.cn`
- `service.vqln.cn`
- `service.fgxzt.cn`

The random middle segment (4–6 characters) suggests **algorithmic domain generation (DGA)** or **bulk registration via a single registrar account**.

**Significance:** This pattern enables high-confidence detection rules:
```
Sigma-style:
selection:
  sender|endswith: '.cn'
  sender|contains: 'service.'
```

---

### Finding #5: Time-Based Campaign Intensity
First day (22-9-2025) found 4 phishing emails, and then increased to 18 -> 20 -> 21 -> 3
the numbers were so random, evereyday they increased and decreased at random pattern, but they ended up to 11 phishing email in 06-10-2025

**Hints to discuss:**
- Did the campaign ramp up gradually or start hot?
- Was there a quiet period mid-campaign? (Look at 2025-09-27 — only 3 emails — possibly attackers regrouping or rotating infrastructure)
- Was there a peak day? (2025-10-02 = 26 emails)
- Pattern of UTC times suggests targeting Japanese business hours?

---

## 4. Subject Line & Lure Analysis

The campaign employed **brand-specific social engineering lures** mapped to each impersonated company:

| Lure Category | Example | Brands |
|---------------|---------|--------|
| **Shipping urgency** | "Shipment Re-Delivery Reminder" | Sagawa, DHL, Japan Post |
| **Account compromise** | "Important: Please confirm your account information" | iCloud, Apple |
| **Service suspension** | "Pocket Card Usage Restrictions: Authentication Required" | Pocket Card, View Card |
| **Authority impersonation** | "Notice from the Ministry of Internal Affairs and Communications" | e-Tax |
| **Loyalty/rewards** | "Earn double points when using Eki-net" | eki-net, ANA Card |

**Tradecraft notes:**
- All lures invoke **urgency** or **fear of loss** (suspension, missed delivery, missing miles)
- Subjects are in **Japanese**, requiring native-language understanding by the attacker
- Subject lines align with each brand's authentic communication patterns

---

## 5. Methodology

This analysis was conducted using the following workflow:

1. **Data Ingestion**: The phishing email tracker CSV (`2025-10-06-Japanese-phishing-email-tracker.csv`) was imported into Excel for structured analysis.

2. **Macro Analysis**: 
   - Three summary views were generated (by company, by date, by IP) to identify campaign-wide patterns.
   - A pivot table was constructed mapping sender IPs to impersonated brands to detect infrastructure reuse.

3. **Sample Selection**: Three representative emails were selected for deeper analysis based on impersonated brand significance:
   - Yodobashi.com (2025-09-22 18:00 UTC) — first email + reverse DNS data
   - Sagawa Express (most-impersonated brand)
   - Pocket Card (high VT detection signal)

4. **IOC Enrichment**:
   - URL reputation lookups via VirusTotal
   - IP geolocation and ASN lookup via WHOIS
   - First-seen dates extracted from the dataset

5. **Pattern Identification**: Domain naming conventions, sender IP clustering, and temporal patterns were analyzed.

**Tools used:**
- Microsoft Excel (data analysis, pivot tables)
- Notepad++ (raw .eml inspection)
- VirusTotal (URL reputation)
- WHOIS lookups (DomainTools / whois.com)
- AbuseIPDB (IP reputation)

---

## 6. Indicators of Compromise (IOCs)

> Full IOC list is provided in companion file `iocs.csv`. Below is a curated high-confidence subset.



### Finding #6: Burner Sender Domain Tradecraft

Analysis revealed that **all 163 unique sender domains were used exactly once** 
across 207 emails — a 1:1 ratio reflecting deliberate single-use infrastructure.

This burner-domain strategy ensures:
- Each domain is "clean" at send-time (no prior reputation)  
- Blocklisting any individual domain provides zero defensive value
- The attacker's domain registration capacity is the only bottleneck

Defenders must shift from domain-based to **pattern-based detection** 
(e.g., `service.[6-char].cn` regex matching).

### High-Confidence Sender IPs (reused across ≥3 brands)

```
161.248.31.122
161.248.31.187  
161.248.31.179
161.248.31.127
161.248.31.0/24 (entire subnet exhibits suspicious activity)
107.174.196.17
192.3.60.204
163.61.75.150
160.191.52.58
```

### Sender Domain Pattern

```
*.cn — High confidence (100% of campaign)
service.*.cn — Very high confidence pattern
```

### Sample Phishing URLs (do not click)

```
https://fumious.umfqrit.cn/login_index/
https://dhl-closeariu.kaixuankio.cn/portal_login_exp/getQuoteTab/
https://teretmoneyfic.zcabskst9.cn/login_index/
https://e-tax-centesim.cgfjcpi.cn/loginouudividua/
https://removeacle.slwendk.cn/netservice/login/
```

### Infrastructure

```
ASN: AS45899 (VNPT-AS-VN)
Hosting Provider: Thu Dau Mot Tnu Service Consulting Company Limited
Country: Vietnam
TLD Used (Deceptive): .cn (Chinese)
```

---
> **Important Note**: 
Sender domains analysis deprioritized - all 163 are single-use burner domains as documented in Finding #6. Individual VT lookups would not yield actionable intelligence.
## 7. MITRE ATT&CK Mapping
---
| Tactic | Technique | ID | Evidence |
|--------|-----------|-----|----------|
| **Resource Development** | Acquire Infrastructure: Domains | T1583.001 | 163 unique `.cn` domains registered for campaign |
| **Resource Development** | Acquire Infrastructure: Virtual Private Server | T1583.003 | Hosting on AS45899 (VNPT, Vietnam) |
| **Resource Development** | Establish Accounts: Email Accounts | T1585.002 | 163 unique sender email addresses |
| **Initial Access** | Phishing: Spearphishing Link | T1566.002 | All 207 emails contained malicious links |
| **Defense Evasion** | Impersonation | T1656 | 39 legitimate Japanese brands impersonated |

---

## 8. Defensive Recommendations

### Email Gateway Layer

1. **Flag or quarantine** emails with sender domains under `.cn` TLD when recipient is a Japanese consumer (Japan-targeted environments).
2. **Block** sender domains matching the pattern `service.*.cn` with a 6-character or shorter random middle segment.
3. **Enforce** SPF, DKIM, and DMARC strict policy (`p=reject`) for impersonated domains where authoritative records exist.

### Network Layer

4. **Implement DNS Response Policy Zones (RPZ)** to block newly-registered `.cn` domains (NRD feed within 7 days of registration).
5. **Block outbound connections** to the listed IOC IP ranges, particularly `161.248.31.0/24`.
6. **Inspect** all outbound traffic to AS45899 — if no legitimate Vietnamese business need exists, consider full ASN blocking.

### Endpoint Layer

7. **Deploy URL sandboxing** for all email-embedded links (e.g., Microsoft Defender for Office 365 Safe Links).
8. **Implement browser-level protection** against newly-registered domains.

### User Awareness

9. **Targeted Japanese-language training** focused on the lure patterns observed: shipment delays, account suspensions, authentication renewal.
10. **Visual indicator training**: legitimate Japanese brands rarely communicate via `.cn` domains — train users to inspect sender domain TLD.

### Threat Intelligence

11. **Submit IOCs** to MISP, AlienVault OTX, and equivalent sharing platforms.
12. **Subscribe to NRD (Newly Registered Domains)** feeds with a focus on `.cn` and `.tk`, `.xyz` TLDs.

---

## 9. Conclusion

This campaign represents a **mature, coordinated phishing operation** targeting Japanese consumers, characterized by:

- **Scale**: 207 emails across 39 brands in 15 days
- **Tradecraft sophistication**: Multi-jurisdictional infrastructure (Vietnam hosting + Chinese TLDs), fresh URLs, brand-tailored lures
- **Operational discipline**: Sender IP reuse patterns indicate centralized infrastructure management
- **Detection evasion**: Zero-day URLs successfully bypass reputation-based controls

While individual brand impersonation attempts may appear isolated, the unified infrastructure profile demonstrates that defenders should respond with **a campaign-level blocking and detection strategy**, not 39 separate responses.

**Total time invested in this analysis:** 12 hours over 2 days

---

## 10. References

- **Source data**: malware-traffic-analysis.net, 2025-10-06 exercise by Brad Duncan
- **MITRE ATT&CK**: https://attack.mitre.org/
- **VirusTotal**: https://www.virustotal.com/
- **MISP Project**: https://www.misp-project.org/

---

## Appendix A: Complete IOC List

> See companion file: `iocs.csv`

## Appendix B: Pivot Analysis (Sender IP × Brand)

> See companion file: `phishing-tracker.xlsx`, sheet "Pivot"

---

*Report prepared by Owais Boshnak | [owais-boshnak.com](https://owais-boshnak.com) | GitHub: https://github.com/wesssso512*
