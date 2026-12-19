# drag0n Scan Report


- **Engagement:** YCTP assessment

- **Target(s):** k9a22b68d4ba21a33bc9a6c9f01bfda82.playat.flagyard.com, yctp.net, alraziuni.edu.ye, ust.edu.ye, localhost

- **Repo paths:** /home/MAKEITREAL/targets/juice-shop, /home/MAKEITREAL/Desktop/YCTP

- **Images:** node:*, yctp/*:*

- **Run ID:** juice-src

- **Timestamp:** 2026-12-19T14:05:27+00:00

- **Scan modes/tools:** drag0n_engine.operator, cve-rollup, semgrep, trivy


---


## Executive Summary


- **Total findings:** 147


| Severity | Count |

|----------|-------|

| Critical | 30 |

| High | 48 |

| Medium | 26 |

| Low | 43 |

| Informational | 0 |

| **Total** | **147** |



> Severities are each scanning tool's own rating, not a drag0n judgement. Configuration/hardening findings carry the scanner's hardening rating — a best-practice recommendation, not a confirmed exploitable vulnerability. Only findings with status "validated" have a reproducible, drag0n-confirmed proof.


- **LLM-verified findings:** 0


---


## Fix first — prioritized remediation


> Ordered by what to do first: drag0n-confirmed (validated) issues, then actively-exploited (CISA KEV), then severity and exploitation probability. Each item is one fix; a version upgrade clears all of that version's CVEs at once. This ranks the fixes; it does not re-rate severity.


1. **[critical]** Set a more restrictive cidr range — clears 15

2. **[critical]** Switch to HTTPS to benefit from TLS security features — clears 5

3. **[critical]** upgrade to 4.2.0

4. **[critical]** upgrade to 4.0.0

5. **[critical]** upgrade to 2.0.8

6. **[critical]** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image and monitor for updates.

7. **[critical]** Upgrade handlebars (currently 4.7.9) to 4.7.10 — one upgrade clears these 3 known CVE(s).

8. **[critical]** Upgrade jsonwebtoken (currently 0.1.0) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).

9. **[critical]** Upgrade jsonwebtoken (currently 0.4.0) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).

10. **[critical]** Upgrade lodash (currently 2.4.2) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).

11. **[critical]** Upgrade tar (currently 6.2.1) to a patched release (see per-CVE fixes) — one upgrade clears these 25 known CVE(s).

12. **[critical]** Upgrade vite (currently 8.3.0) to a patched release (see per-CVE fixes) — one upgrade clears these 7 known CVE(s).


---


## Scope & Methodology


- **Target(s):** k9a22b68d4ba21a33bc9a6c9f01bfda82.playat.flagyard.com, yctp.net, alraziuni.edu.ye, ust.edu.ye, localhost

- **Repo paths:** /home/MAKEITREAL/targets/juice-shop, /home/MAKEITREAL/Desktop/YCTP

- **Images:** node:*, yctp/*:*



This assessment was produced by drag0n's deterministic pipeline: reconnaissance and asset discovery, finding ranking, targeted hunting, and — where authorized — scope-gated exploit confirmation. All target traffic is routed through a scope-enforcing proxy; a finding is marked validated only when a real, reproducible proof was obtained. Tools used in this run: drag0n_engine.operator, cve-rollup, semgrep, trivy.


Per-finding confidence reflects the detecting tool's own rating or reliability for that check, not a drag0n per-finding computation.


**Scan coverage:** Scanners that ran: semgrep, trivy. All planned scanners for this run completed.


---


## Findings


Sorted critical → informational. PoC/request bodies are sensitive and are NOT included inline; full PoC scripts and raw tool output live in ``drag0n_run_artifacts/<run_id>/`` (see footer).


### Overview by rule


| Rule | Severity | Count |

|------|----------|-------|

| AWS-0054 | Critical | 5 |

| AWS-0104 | Critical | 15 |

| CVE-2023-46233 in crypto-js | Critical | 1 |

| CVE-2026-71851 in crypto-js | Critical | 1 |

| CVE-2026-90711 in proxy-addr | Critical | 1 |

| GHSA-5mrr-rgp6-x4gr in marsdb | Critical | 1 |

| handlebars 4.7.9 — 3 known CVEs (dependency) | Critical | 1 |

| jsonwebtoken 0.1.0 — 5 known CVEs (dependency) | Critical | 1 |

| jsonwebtoken 0.4.0 — 5 known CVEs (dependency) | Critical | 1 |

| lodash 2.4.2 — 4 known CVEs (dependency) | Critical | 1 |

| tar 6.2.1 — 25 known CVEs (dependency) | Critical | 1 |

| vite 8.3.0 — 7 known CVEs (dependency) | Critical | 1 |

| AWS-0037 | High | 3 |

| AWS-0052 | High | 5 |

| AWS-0053 | High | 5 |

| AWS-0164 | High | 7 |

| CVE-2016-1000223 in jws | High | 1 |

| CVE-2020-15084 in express-jwt | High | 1 |

| CVE-2025-65945 in jws | High | 1 |

| CVE-2026-111181 in body-parser | High | 1 |

| CVE-2026-113872 in multer | High | 1 |

| CVE-2026-137200 in engine.io | High | 1 |

| CVE-2026-140009 in ws | High | 1 |

| CVE-2026-140009 in ws | High | 1 |

| CVE-2026-144306 in engine.io | High | 1 |

| CVE-2026-19481 in @fastify/busboy | High | 1 |

| CVE-2026-84375 in js-yaml | High | 1 |

| CVE-2026-87776 in compression | High | 1 |

| DS-0002 | High | 1 |

| DS-0025 | High | 1 |

| private-key | High | 1 |

| private-key | High | 1 |

| private-key | High | 1 |

| GHSA-5p4m-2wfm-xmqj in js-yaml | High | 1 |

| NSWG-ECO-428 in base64url | High | 1 |

| basic-ftp 5.3.1 — 3 known CVEs (dependency) | High | 1 |

| brace-expansion 1.1.18 — 3 known CVEs (dependency) | High | 1 |

| drag0n-js-eval | High | 3 |

| moment 2.0.0 — 3 known CVEs (dependency) | High | 1 |

| sanitize-html 1.4.2 — 11 known CVEs (dependency) | High | 1 |

| undici 5.29.0 — 16 known CVEs (dependency) | High | 1 |

| ws 8.18.0 — 3 known CVEs (dependency) | High | 1 |

| AWS-0178 | Medium | 5 |

| drag0n-js-innerhtml-assignment | Medium | 2 |

| CVE-2021-23771 in notevil | Medium | 1 |

| CVE-2021-32822 in hbs | Medium | 1 |

| CVE-2026-137201 in semver | Medium | 1 |

| CVE-2026-144291 in glob | Medium | 1 |

| CVE-2026-15603 in morgan | Medium | 1 |

| CVE-2026-17495 in moment | Medium | 1 |

| CVE-2026-31808 in file-type | Medium | 1 |

| CVE-2026-41907 in uuid | Medium | 1 |

| CVE-2026-74866 in @fastify/busboy | Medium | 1 |

| CVE-2026-87859 in morgan | Medium | 1 |

| DS-0001 | Medium | 1 |

| DS-0001 | Medium | 1 |

| jwt-token | Medium | 1 |

| jwt-token | Medium | 1 |

| GHSA-rvg8-pwq2-xj7q in base64url | Medium | 1 |

| css-what 8.0.0 — 3 known CVEs (dependency) | Medium | 1 |

| fast-uri 3.1.8 — 4 known CVEs (dependency) | Medium | 1 |

| ip-address 10.4.0 — 5 known CVEs (dependency) | Medium | 1 |

| qs 6.15.3 — 3 known CVEs (dependency) | Medium | 1 |

| AWS-0017 | Low | 2 |

| AWS-0124 | Low | 35 |

| CVE-2025-14505 in elliptic | Low | 1 |

| CVE-2025-57349 in messageformat | Low | 1 |

| CVE-2026-3449 in @tootallnate/once | Low | 1 |

| DS-0026 | Low | 3 |



### [critical] AWS-0054: Listener for application load balancer does not use HTTPS.


- **Severity:** critical

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Affected locations** (5):

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:156 (b844c575f887)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:156 (ab1a1bbb0038)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:156 (d8c407272d8e)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:157 (da13608e89b7)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:157 (5688122ecc4c)

- **Description:** Listener for application load balancer does not use HTTPS.

- **Impact:** A critical configuration/hardening gap that substantially weakens the system's security posture or defense-in-depth. Not, on its own, a directly exploitable vulnerability; severity reflects the scanner's hardening rating.

- **Remediation:** Switch to HTTPS to benefit from TLS security features

- **References:** AWS-0054



### [critical] AWS-0104: Security group rule allows unrestricted egress to any IP address.


- **Severity:** critical

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Affected locations** (15):

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:85 (15e16112adc6)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:111 (b867fa45acf7)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:238 (15a99b4df2e4)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:85 (2317ef5fca98)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:111 (b60c501cd9af)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:238 (d5ecfa88de8d)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:85 (dd11d5b65dfd)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:111 (19942811aa94)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:238 (9661869c8bdb)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:86 (b842077150ea)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:112 (e5c98c0f1ff0)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:239 (e60ded80d0f1)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:86 (900d6a1e9b15)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:112 (d7d71b77f62e)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:239 (b694f47683de)

- **Description:** Security group rule allows unrestricted egress to any IP address.

- **Impact:** A critical configuration/hardening gap that substantially weakens the system's security posture or defense-in-depth. Not, on its own, a directly exploitable vulnerability; severity reflects the scanner's hardening rating.

- **Remediation:** Set a more restrictive cidr range

- **References:** AWS-0104



### [critical] CVE-2023-46233 in crypto-js


- **ID:** dcda1e694089

- **Severity:** critical — **CVSS:** 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** crypto-js 3.3.0

- **Description:** crypto-js: PBKDF2 1,000 times weaker than specified in 1993 and 1.3M times weaker than current standard

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** upgrade to 4.2.0

- **References:** [CWE-328](https://cwe.mitre.org/data/definitions/328.html), [CVE-2023-46233](https://nvd.nist.gov/vuln/detail/CVE-2023-46233)



### [critical] CVE-2026-71851 in crypto-js


- **ID:** 357eb7413364

- **Severity:** critical — **CVSS:** 9.1 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** crypto-js 3.3.0

- **Description:** crypto-js: crypto-js: Insufficient Entropy in Cryptographic Secret Generation via Vulnerable CryptoJS Dependency Chain

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** upgrade to 4.0.0

- **References:** [CWE-331](https://cwe.mitre.org/data/definitions/331.html), [CVE-2026-71851](https://nvd.nist.gov/vuln/detail/CVE-2026-71851)



### [critical] CVE-2026-90711 in proxy-addr


- **ID:** 0c1786a03c66

- **Severity:** critical — **CVSS:** 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** proxy-addr 2.0.7

- **Description:** proxy-addr: proxy-addr vulnerable to IP spoofing via IPv4-mapped IPv6 trust subnet

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** upgrade to 2.0.8

- **References:** [CWE-290](https://cwe.mitre.org/data/definitions/290.html), [CVE-2026-90711](https://nvd.nist.gov/vuln/detail/CVE-2026-90711)



### [critical] GHSA-5mrr-rgp6-x4gr in marsdb


- **ID:** 5a0d5341c4a2

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** marsdb 0.6.11

- **Description:** Command Injection in marsdb

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image and monitor for updates.

- **References:** [GHSA-5MRR-RGP6-X4GR](https://nvd.nist.gov/vuln/detail/GHSA-5MRR-RGP6-X4GR)



### [critical] handlebars 4.7.9 — 3 known CVEs (dependency)


- **ID:** 52ed24bc3573

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency handlebars 4.7.9: 2 critical, 1 medium. Fixed in: 4.7.10. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2026-106445 [critical]

  - CVE-2026-106446 [critical]

  - CVE-2026-106444 [medium]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade handlebars (currently 4.7.9) to 4.7.10 — one upgrade clears these 3 known CVE(s).



### [critical] jsonwebtoken 0.1.0 — 5 known CVEs (dependency)


- **ID:** b27e860aabef

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency jsonwebtoken 0.1.0: 1 critical, 2 high, 2 medium. Fixed in: 4.2.2, 9.0.0, >=4.2.2. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2015-9235 [critical]

  - CVE-2022-23539 [high]

  - NSWG-ECO-17 [high]

  - CVE-2022-23540 [medium]

  - CVE-2022-23541 [medium]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade jsonwebtoken (currently 0.1.0) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [critical] jsonwebtoken 0.4.0 — 5 known CVEs (dependency)


- **ID:** 3b79695f2ba4

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency jsonwebtoken 0.4.0: 1 critical, 2 high, 2 medium. Fixed in: 4.2.2, 9.0.0, >=4.2.2. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2015-9235 [critical]

  - CVE-2022-23539 [high]

  - NSWG-ECO-17 [high]

  - CVE-2022-23540 [medium]

  - CVE-2022-23541 [medium]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade jsonwebtoken (currently 0.4.0) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [critical] lodash 2.4.2 — 4 known CVEs (dependency)


- **ID:** 759882572563

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency lodash 2.4.2: 1 critical, 2 high, 1 low. Fixed in: 4.17.12, >=4.17.11, 4.17.21, >=4.17.5. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2019-10744 [critical]

  - CVE-2018-16487 [high]

  - CVE-2021-23337 [high]

  - CVE-2018-3721 [low]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade lodash (currently 2.4.2) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [critical] tar 6.2.1 — 25 known CVEs (dependency)


- **ID:** dd1fc307573c

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 25 known CVE(s) that trivy/grype report for the dependency tar 6.2.1: 1 critical, 21 high, 3 medium. Fixed in: 7.5.19, 8.0.0, 8.0.2, 7.5.3, 7.5.4, 7.5.7 (+7 more). This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (25):

  - CVE-2026-59873 [critical]

  - CVE-2026-140118 [high]

  - CVE-2026-140119 [high]

  - CVE-2026-140229 [high]

  - CVE-2026-140230 [high]

  - CVE-2026-140231 [high]

  - CVE-2026-140234 [high]

  - CVE-2026-140236 [high]

  - CVE-2026-140238 [high]

  - CVE-2026-140239 [high]

  - CVE-2026-140240 [high]

  - CVE-2026-140244 [high]

  - CVE-2026-140246 [high]

  - CVE-2026-140247 [high]

  - CVE-2026-23745 [high]

  - CVE-2026-23950 [high]

  - CVE-2026-24842 [high]

  - CVE-2026-26960 [high]

  - CVE-2026-29786 [high]

  - CVE-2026-31802 [high]

  - CVE-2026-59874 [high]

  - CVE-2026-73566 [high]

  - CVE-2026-53655 [medium]

  - CVE-2026-59871 [medium]

  - CVE-2026-59875 [medium]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade tar (currently 6.2.1) to a patched release (see per-CVE fixes) — one upgrade clears these 25 known CVE(s).



### [critical] vite 8.3.0 — 7 known CVEs (dependency)


- **ID:** 74701a382232

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 7 known CVE(s) that trivy/grype report for the dependency vite 8.3.0: 1 critical, 1 high, 4 medium, 1 low. Fixed in: 8.3.7, 8.2.5, 8.1.7, 7.3.8, 6.4.6, 8.3.3, 8.2.4, 8.1.6, 7.3.7, 6.4.4, 8.3.3, 8.2.4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (7):

  - CVE-2026-140097 [critical]

  - CVE-2026-112942 [high]

  - CVE-2026-112943 [medium]

  - CVE-2026-112944 [medium]

  - CVE-2026-112946 [medium]

  - CVE-2026-112947 [medium]

  - CVE-2026-112945 [low]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade vite (currently 8.3.0) to a patched release (see per-CVE fixes) — one upgrade clears these 7 known CVE(s).



### [high] AWS-0037: File system is not encrypted.


- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Affected locations** (3):

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:250 (bf6b3aaaecfe)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:250 (cefb4bbc3298)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:250 (d256d92b6619)

- **Description:** File system is not encrypted.

- **Impact:** A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.

- **Remediation:** Enable encryption for EFS

- **References:** AWS-0037



### [high] AWS-0052: Application load balancer is not set to drop invalid headers.


- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Affected locations** (5):

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:121 (55c76f9eb438)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:121 (b49dc63d5fe7)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:121 (ea0ed5d6980c)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:122 (2b1cfe5b93c7)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:122 (54110a722f96)

- **Description:** Application load balancer is not set to drop invalid headers.

- **Impact:** A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.

- **Remediation:** Set drop_invalid_header_fields to true

- **References:** AWS-0052



### [high] AWS-0053: Load balancer is exposed publicly.


- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Affected locations** (5):

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:123 (8562993664b4)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:123 (741ef94ebc0e)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:123 (ee7aead90f57)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:124 (df0a949ac29c)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:124 (b94cde788eeb)

- **Description:** Load balancer is exposed publicly.

- **Impact:** A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.

- **Remediation:** Switch to an internal load balancer or add a tfsec ignore

- **References:** AWS-0053



### [high] AWS-0164: Subnet associates public IP address.


- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Affected locations** (7):

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:22 (8ae91e9731e1)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:22 (7abaebd1c5bc)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:22 (93a4b8f1c63b)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:23 (9661341a3bb7)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:23 (5582d6dab60e)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:23 (a9a430ae5a5c)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:23 (d5d9876171ee)

- **Description:** Subnet associates public IP address.

- **Impact:** A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.

- **Remediation:** Set the instance to not be publicly accessible

- **References:** AWS-0164



### [high] CVE-2016-1000223 in jws


- **ID:** c9ae4ad07522

- **Severity:** high — **CVSS:** 8.7 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** jws 0.2.6

- **Description:** Forgeable Public/Private Tokens

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to >=3.0.0

- **References:** [CVE-2016-1000223](https://nvd.nist.gov/vuln/detail/CVE-2016-1000223)



### [high] CVE-2020-15084 in express-jwt


- **ID:** 016d79361060

- **Severity:** high — **CVSS:** 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** express-jwt 0.1.3

- **Description:** Authorization bypass in express-jwt

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 6.0.0

- **References:** [CWE-285](https://cwe.mitre.org/data/definitions/285.html), [CVE-2020-15084](https://nvd.nist.gov/vuln/detail/CVE-2020-15084)



### [high] CVE-2025-65945 in jws


- **ID:** bff00a06fa05

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** jws 0.2.6

- **Description:** node-jws: auth0/node-jws: Improper signature verification in HS256 algorithm

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 3.2.3, 4.0.1

- **References:** [CWE-347](https://cwe.mitre.org/data/definitions/347.html), [CVE-2025-65945](https://nvd.nist.gov/vuln/detail/CVE-2025-65945)



### [high] CVE-2026-111181 in body-parser


- **ID:** f74026a7f894

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** body-parser 1.20.6

- **Description:** body-parser: body-parser: Denial of Service via unhandled decompression stream error

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 2.4.0, 1.20.9

- **References:** [CWE-248](https://cwe.mitre.org/data/definitions/248.html), [CVE-2026-111181](https://nvd.nist.gov/vuln/detail/CVE-2026-111181)



### [high] CVE-2026-113872 in multer


- **ID:** 73cdb719b3f0

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** multer 2.4.0

- **Description:** multer: multer: Denial of Service via aborted request during asynchronous file filtering

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 2.5.0

- **References:** [CWE-248](https://cwe.mitre.org/data/definitions/248.html), [CVE-2026-113872](https://nvd.nist.gov/vuln/detail/CVE-2026-113872)



### [high] CVE-2026-137200 in engine.io


- **ID:** 40069d022869

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** engine.io 6.6.11

- **Description:** engine.io: engine.io: Denial of Service via unhandled socket upgrade errors

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 6.6.12

- **References:** [CWE-248](https://cwe.mitre.org/data/definitions/248.html), [CVE-2026-137200](https://nvd.nist.gov/vuln/detail/CVE-2026-137200)



### [high] CVE-2026-140009 in ws


- **ID:** 0b1adde6100e

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** ws 8.21.3

- **Description:** ws: ws: Denial of Service via unbounded Pong response buffering

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 5.2.8, 6.2.7, 7.5.14, 8.23.0

- **References:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CVE-2026-140009](https://nvd.nist.gov/vuln/detail/CVE-2026-140009)



### [high] CVE-2026-140009 in ws


- **ID:** 04a1ca2cfae9

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** ws 8.21.0

- **Description:** ws: ws: Denial of Service via unbounded Pong response buffering

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 5.2.8, 6.2.7, 7.5.14, 8.23.0

- **References:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CVE-2026-140009](https://nvd.nist.gov/vuln/detail/CVE-2026-140009)



### [high] CVE-2026-144306 in engine.io


- **ID:** c593c3325ca0

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** engine.io 6.6.11

- **Description:** Socket.IO: Engine.IO DoS via memory exhaustion

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 6.6.13

- **References:** [CWE-770](https://cwe.mitre.org/data/definitions/770.html), [CVE-2026-144306](https://nvd.nist.gov/vuln/detail/CVE-2026-144306)



### [high] CVE-2026-19481 in @fastify/busboy


- **ID:** 8515847bf40b

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** @fastify/busboy 2.1.1

- **Description:** fastify/busboy: fastify/busboy: Denial of Service from crafted form-data headers

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 3.2.1

- **References:** [CWE-754](https://cwe.mitre.org/data/definitions/754.html), [CVE-2026-19481](https://nvd.nist.gov/vuln/detail/CVE-2026-19481)



### [high] CVE-2026-84375 in js-yaml


- **ID:** 8213a75f09c1

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** js-yaml 3.15.0

- **Description:** js-yaml: js-yaml: Denial of Service vulnerability in YAML parsing

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 4.3.2, 3.15.2

- **References:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CVE-2026-84375](https://nvd.nist.gov/vuln/detail/CVE-2026-84375)



### [high] CVE-2026-87776 in compression


- **ID:** ddec24681c5a

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** compression 1.8.1

- **Description:** compression: compression: Denial of Service via memory leak on premature response close

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 1.8.2

- **References:** [CWE-401](https://cwe.mitre.org/data/definitions/401.html), [CVE-2026-87776](https://nvd.nist.gov/vuln/detail/CVE-2026-87776)



### [high] DS-0002: Specify at least 1 USER command in Dockerfile with non-root user as argument


- **ID:** 6eb86b635d01

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/juice-shop/test/smoke/Dockerfile

- **Description:** Specify at least 1 USER command in Dockerfile with non-root user as argument

- **Impact:** A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.

- **Remediation:** Add 'USER <non root user name>' line to the Dockerfile

- **References:** DS-0002



### [high] DS-0025: '--no-cache' is missed: apk add curl


- **ID:** 9e56db074361

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/juice-shop/test/smoke/Dockerfile:3

- **Description:** '--no-cache' is missed: apk add curl

- **Impact:** A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.

- **Remediation:** Add '--no-cache' to 'apk add' in Dockerfile

- **References:** DS-0025



### [high] Exposed secret: Asymmetric Private Key


- **ID:** bf4b4609f340

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** trivy detected a likely committed secret (Asymmetric Private Key) at infrastructure/terraform/networking.tf:171. The value is redacted from this report; confirm it in the 0600 run artifact, then treat it as compromised.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it.

- **References:** private-key



### [high] Exposed secret: Asymmetric Private Key


- **ID:** e77a1c765014

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** trivy detected a likely committed secret (Asymmetric Private Key) at lib/insecurity.ts:21. The value is redacted from this report; confirm it in the 0600 run artifact, then treat it as compromised.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it.

- **References:** private-key



### [high] Exposed secret: Asymmetric Private Key


- **ID:** 7b7467d9f425

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** trivy detected a likely committed secret (Asymmetric Private Key) at terraform/networking.tf:171. The value is redacted from this report; confirm it in the 0600 run artifact, then treat it as compromised.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it.

- **References:** private-key



### [high] GHSA-5p4m-2wfm-xmqj in js-yaml


- **ID:** c0360d65e472

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** js-yaml 3.15.0

- **Description:** JS-YAML: Quadratic CPU consumption in !!omap resolution (3.x and 4.x) — CVE-2026-59870 fix not backported

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 4.3.1, 3.15.1

- **References:** [GHSA-5P4M-2WFM-XMQJ](https://nvd.nist.gov/vuln/detail/GHSA-5P4M-2WFM-XMQJ)



### [high] NSWG-ECO-428 in base64url


- **ID:** 45a9b8611847

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** base64url 0.0.6

- **Description:** Out-of-bounds Read

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to >=3.0.0

- **References:** [NSWG-ECO-428](https://nvd.nist.gov/vuln/detail/NSWG-ECO-428)



### [high] basic-ftp 5.3.1 — 3 known CVEs (dependency)


- **ID:** 52b7e9b02927

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency basic-ftp 5.3.1: 1 high, 2 medium. Fixed in: 6.2.1, 6.2.4, 6.2.3. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2026-102990 [high]

  - CVE-2026-126345 [medium]

  - CVE-2026-126346 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade basic-ftp (currently 5.3.1) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] brace-expansion 1.1.18 — 3 known CVEs (dependency)


- **ID:** a67032779f1d

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency brace-expansion 1.1.18: 2 high, 1 medium. Fixed in: 5.0.10, 3.0.7, 2.1.5, 1.1.19, 5.0.11, 3.0.8, 2.1.6, 1.1.20, 5.0.12, 3.0.9, 2.1.7, 1.1.21. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2026-102276 [high]

  - CVE-2026-102278 [high]

  - CVE-2026-102277 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade brace-expansion (currently 1.1.18) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] eval()/new Function() on a non-literal executes arbitrary code. Avoid dynamic evaluation; parse data with JSON.parse and…


- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** semgrep

- **Affected locations** (3):

  - /home/MAKEITREAL/targets/juice-shop/lib/xml.ts:12 (97dbc264959a)

  - /home/MAKEITREAL/targets/juice-shop/routes/captcha.ts:22 (88a90656c229)

  - /home/MAKEITREAL/targets/juice-shop/routes/userProfile.ts:65 (6879bb85fcb8)

- **Description:** eval()/new Function() on a non-literal executes arbitrary code. Avoid dynamic evaluation; parse data with JSON.parse and dispatch explicitly.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Review the flagged code path; validate/sanitize all user-controlled input and use parameterized queries or safe APIs.

- **References:** [CWE-95](https://cwe.mitre.org/data/definitions/95.html), drag0n-js-eval



### [high] moment 2.0.0 — 3 known CVEs (dependency)


- **ID:** 87e4d8713807

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency moment 2.0.0: 2 high, 1 medium. Fixed in: 2.19.3, 2.29.2, >=2.11.2. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2017-18214 [high]

  - CVE-2022-24785 [high]

  - CVE-2016-4055 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade moment (currently 2.0.0) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] sanitize-html 1.4.2 — 11 known CVEs (dependency)


- **ID:** cd8bbdb2fd0c

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 11 known CVE(s) that trivy/grype report for the dependency sanitize-html 1.4.2: 1 high, 10 medium. Fixed in: 2.7.1, >=1.4.3, 1.11.4, 2.0.0-beta, 2.3.1, 2.3.2 (+4 more). This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (11):

  - CVE-2022-25887 [high]

  - CVE-2016-1000237 [medium]

  - CVE-2017-16016 [medium]

  - CVE-2019-25225 [medium]

  - CVE-2021-26539 [medium]

  - CVE-2021-26540 [medium]

  - CVE-2024-21501 [medium]

  - CVE-2026-113654 [medium]

  - CVE-2026-113661 [medium]

  - CVE-2026-63670 [medium]

  - NSWG-ECO-154 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade sanitize-html (currently 1.4.2) to a patched release (see per-CVE fixes) — one upgrade clears these 11 known CVE(s).



### [high] undici 5.29.0 — 16 known CVEs (dependency)


- **ID:** a08eaa101643

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 16 known CVE(s) that trivy/grype report for the dependency undici 5.29.0: 5 high, 8 medium, 3 low. Fixed in: 6.29.1, 7.30.1, 8.12.2, 6.27.0, 7.28.0, 8.5.0, 6.24.0, 7.24.0, 6.28.0, 7.29.0, 8.9.0, 7.18.2, 6.23.0, 6.28.1, 7.29.1, 8.10.2. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (16):

  - CVE-2026-109383 [high]

  - CVE-2026-12151 [high]

  - CVE-2026-1526 [high]

  - CVE-2026-2229 [high]

  - CVE-2026-87018 [high]

  - CVE-2026-109932 [medium]

  - CVE-2026-15157 [medium]

  - CVE-2026-1525 [medium]

  - CVE-2026-1527 [medium]

  - CVE-2026-16728 [medium]

  - CVE-2026-16729 [medium]

  - CVE-2026-22036 [medium]

  - CVE-2026-9679 [medium]

  - CVE-2026-11525 [low]

  - CVE-2026-18540 [low]

  - CVE-2026-6733 [low]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade undici (currently 5.29.0) to a patched release (see per-CVE fixes) — one upgrade clears these 16 known CVE(s).



### [high] ws 8.18.0 — 3 known CVEs (dependency)


- **ID:** 99d7fc17cc9d

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency ws 8.18.0: 2 high, 1 medium. Fixed in: 5.2.8, 6.2.7, 7.5.14, 8.23.0, 5.2.5, 6.2.4, 7.5.11, 8.21.0, 8.20.1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2026-140009 [high]

  - CVE-2026-48779 [high]

  - CVE-2026-45736 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade ws (currently 8.18.0) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [medium] AWS-0178: VPC does not have VPC Flow Logs enabled.


- **Severity:** medium

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Affected locations** (5):

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:5 (5b28aa2fae72)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:5 (00852886360f)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:5 (6901830f7105)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:6 (3d7463f0e9ec)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:6 (d488c531794f)

- **Description:** VPC does not have VPC Flow Logs enabled.

- **Impact:** A configuration/hardening finding that weakens best-practice posture or could aid a larger attack. Not a directly exploitable vulnerability on its own.

- **Remediation:** Enable flow logs for VPC

- **References:** AWS-0178



### [medium] Assigning to innerHTML/outerHTML with a non-literal value can inject script and cause XSS. Use textContent, or sanitise …


- **Severity:** medium

- **Confidence:** 0.75

- **Status:** candidate

- **Source:** semgrep

- **Affected locations** (2):

  - /home/MAKEITREAL/targets/juice-shop/frontend/src/assets/private/three.js:11375 (7c289aa2c6ae)

  - /home/MAKEITREAL/targets/juice-shop/frontend/src/hacking-instructor/index.ts:126 (945fc6435a09)

- **Description:** Assigning to innerHTML/outerHTML with a non-literal value can inject script and cause XSS. Use textContent, or sanitise the HTML before insertion.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Review the flagged code path and harden the affected logic; validate user-controlled input.

- **References:** [CWE-79](https://cwe.mitre.org/data/definitions/79.html), drag0n-js-innerhtml-assignment



### [medium] CVE-2021-23771 in notevil


- **ID:** 1091875cd928

- **Severity:** medium — **CVSS:** 6.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** notevil 1.3.3

- **Description:** Sandbox escape in notevil and argencoders-notevil

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html), [CVE-2021-23771](https://nvd.nist.gov/vuln/detail/CVE-2021-23771)



### [medium] CVE-2021-32822 in hbs


- **ID:** 4ce5d68d029d

- **Severity:** medium — **CVSS:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** hbs 4.2.1

- **Description:** hbs: Insertion of Sensitive Information into Externally-Accessible File or Directory and Exposure of Sensitive Information to an Unauthorized Actor

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-538](https://cwe.mitre.org/data/definitions/538.html), [CVE-2021-32822](https://nvd.nist.gov/vuln/detail/CVE-2021-32822)



### [medium] CVE-2026-137201 in semver


- **ID:** 17692952f1d6

- **Severity:** medium — **CVSS:** 6.2 CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** semver 7.8.5

- **Description:** node-semver is the semver parser for node. Prior to versions 5.7.3, 6. ...

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 5.7.3, 6.3.2, 7.8.6

- **References:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CVE-2026-137201](https://nvd.nist.gov/vuln/detail/CVE-2026-137201)



### [medium] CVE-2026-144291 in glob


- **ID:** 919f7d4d436f

- **Severity:** medium — **CVSS:** 6.3 CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N (v4.0)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** glob 7.2.3

- **Description:** Glob matches files using patterns the shell uses. Prior to 14.0.6, the ...

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 14.0.6

- **References:** [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [CVE-2026-144291](https://nvd.nist.gov/vuln/detail/CVE-2026-144291)



### [medium] CVE-2026-15603 in morgan


- **ID:** 13b73a3c23eb

- **Severity:** medium — **CVSS:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** morgan 1.11.0

- **Description:** morgan: morgan: Log Forging via unescaped Unicode line separators

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 1.12.0

- **References:** [CWE-117](https://cwe.mitre.org/data/definitions/117.html), [CVE-2026-15603](https://nvd.nist.gov/vuln/detail/CVE-2026-15603)



### [medium] CVE-2026-17495 in moment


- **ID:** 24749fed6d00

- **Severity:** medium — **CVSS:** 5.9 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** moment 2.30.1

- **Description:** moment: Moment: Path Traversal via crafted non-string input to locale function

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 2.31.0

- **References:** [CWE-27](https://cwe.mitre.org/data/definitions/27.html), [CVE-2026-17495](https://nvd.nist.gov/vuln/detail/CVE-2026-17495)



### [medium] CVE-2026-31808 in file-type


- **ID:** bd4ed99bcd5c

- **Severity:** medium — **CVSS:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** file-type 16.5.4

- **Description:** file-type: file-type: Denial of Service due to infinite loop in ASF file parsing

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 21.3.1

- **References:** [CWE-835](https://cwe.mitre.org/data/definitions/835.html), [CVE-2026-31808](https://nvd.nist.gov/vuln/detail/CVE-2026-31808)



### [medium] CVE-2026-41907 in uuid


- **ID:** b69a66b041bf

- **Severity:** medium — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** uuid 8.3.2

- **Description:** uuid: uuid: Out-of-bounds write vulnerability impacts data integrity and confidentiality

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 11.1.1, 12.0.1, 13.0.1

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2026-41907](https://nvd.nist.gov/vuln/detail/CVE-2026-41907)



### [medium] CVE-2026-74866 in @fastify/busboy


- **ID:** e23ad5f673e2

- **Severity:** medium — **CVSS:** 5.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** @fastify/busboy 2.1.1

- **Description:** @fastify/busboy: @fastify/busboy: CRLF injection via multipart Content-Disposition filename and name

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 3.2.2

- **References:** [CWE-93](https://cwe.mitre.org/data/definitions/93.html), [CVE-2026-74866](https://nvd.nist.gov/vuln/detail/CVE-2026-74866)



### [medium] CVE-2026-87859 in morgan


- **ID:** bb1ab2796590

- **Severity:** medium — **CVSS:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** morgan 1.11.0

- **Description:** morgan: morgan: Log Injection via unescaped double quote in log fields

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 1.12.1

- **References:** [CWE-117](https://cwe.mitre.org/data/definitions/117.html), [CVE-2026-87859](https://nvd.nist.gov/vuln/detail/CVE-2026-87859)



### [medium] DS-0001: Specify a tag in the 'FROM' statement for image 'alpine'


- **ID:** eb9318e73bca

- **Severity:** medium

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/juice-shop/test/smoke/Dockerfile:1

- **Description:** Specify a tag in the 'FROM' statement for image 'alpine'

- **Impact:** A configuration/hardening finding that weakens best-practice posture or could aid a larger attack. Not a directly exploitable vulnerability on its own.

- **Remediation:** Add a tag to the image in the 'FROM' statement

- **References:** DS-0001



### [medium] DS-0001: Specify a tag in the 'FROM' statement for image 'gcr.io/distroless/nodejs24-debian13'


- **ID:** c0a95360b112

- **Severity:** medium

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/juice-shop/Dockerfile:23

- **Description:** Specify a tag in the 'FROM' statement for image 'gcr.io/distroless/nodejs24-debian13'

- **Impact:** A configuration/hardening finding that weakens best-practice posture or could aid a larger attack. Not a directly exploitable vulnerability on its own.

- **Remediation:** Add a tag to the image in the 'FROM' statement

- **References:** DS-0001



### [medium] Exposed secret: JWT token


- **ID:** e8ea58c7956f

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** trivy detected a likely committed secret (JWT token) at frontend/src/app/app.guard.spec.ts:46. The value is redacted from this report; confirm it in the 0600 run artifact, then treat it as compromised.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it.

- **References:** jwt-token



### [medium] Exposed secret: JWT token


- **ID:** cbe3a48a28b5

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** trivy detected a likely committed secret (JWT token) at frontend/src/app/last-login-ip/last-login-ip.component.spec.ts:72. The value is redacted from this report; confirm it in the 0600 run artifact, then treat it as compromised.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it.

- **References:** jwt-token



### [medium] GHSA-rvg8-pwq2-xj7q in base64url


- **ID:** 59b246cdf324

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** base64url 0.0.6

- **Description:** Out-of-bounds Read in base64url

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 3.0.0

- **References:** [GHSA-RVG8-PWQ2-XJ7Q](https://nvd.nist.gov/vuln/detail/GHSA-RVG8-PWQ2-XJ7Q)



### [medium] css-what 8.0.0 — 3 known CVEs (dependency)


- **ID:** 84920b25e5fb

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency css-what 8.0.0: 3 medium. Fixed in: 8.1.0. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2026-141399 [medium]

  - CVE-2026-141400 [medium]

  - CVE-2026-141401 [medium]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade css-what (currently 8.0.0) to 8.1.0 — one upgrade clears these 3 known CVE(s).



### [medium] fast-uri 3.1.8 — 4 known CVEs (dependency)


- **ID:** 3eb2facfca5f

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency fast-uri 3.1.8: 2 medium, 2 low. Fixed in: 2.4.8, 3.1.9, 4.2.3. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2026-110180 [medium]

  - CVE-2026-110306 [medium]

  - CVE-2026-110095 [low]

  - CVE-2026-110725 [low]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade fast-uri (currently 3.1.8) to 2.4.8, 3.1.9, 4.2.3 — one upgrade clears these 4 known CVE(s).



### [medium] ip-address 10.4.0 — 5 known CVEs (dependency)


- **ID:** 1fb07093aaf0

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency ip-address 10.4.0: 5 medium. Fixed in: 10.5.1, 10.7.1, 10.7.4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2026-101910 [medium]

  - CVE-2026-101911 [medium]

  - CVE-2026-101912 [medium]

  - CVE-2026-101913 [medium]

  - CVE-2026-111997 [medium]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade ip-address (currently 10.4.0) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [medium] qs 6.15.3 — 3 known CVEs (dependency)


- **ID:** 548be2e4ba96

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency qs 6.15.3: 3 medium. Fixed in: 6.16.1, 6.16.0. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2026-110816 [medium]

  - CVE-2026-82417 [medium]

  - CVE-2026-82562 [medium]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade qs (currently 6.15.3) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [low] AWS-0017: Log group is not encrypted.


- **Severity:** low

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Affected locations** (2):

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/main.tf:126 (1ac57a6dbe07)

  - /home/MAKEITREAL/targets/juice-shop/terraform/main.tf:126 (47ad60314dae)

- **Description:** Log group is not encrypted.

- **Impact:** A minor configuration or best-practice gap with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Enable CMK encryption of CloudWatch Log Groups

- **References:** AWS-0017



### [low] AWS-0124: Security group rule does not have a description.


- **Severity:** low

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Affected locations** (35):

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:81 (933f70397e1a)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:74 (dc6098251cf5)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:67 (a85c3ea75c9b)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:107 (f2982efdc0ed)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:100 (b841e426c9f3)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:234 (612233e236ea)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf:227 (77d705d6fe7c)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:81 (e5e89ef6c661)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:74 (d733f3a9ea96)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:67 (d9ca4e00525c)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:107 (5b3734da2c4a)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:100 (3b02a995c9d0)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:234 (93891cda7cb9)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf:227 (4c8583ad2703)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:81 (659a4d5dff69)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:74 (5b3d641a0d2a)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:67 (24961e37dc05)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:107 (e0777766dc35)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:100 (cfaa5cb48264)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:234 (7c48dd8a6f2a)

  - /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf:227 (6fe5ea208feb)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:68 (12063c488368)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:75 (f1ac65034063)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:82 (96e6854457a7)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:101 (48094cc08423)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:108 (94b6f9682b60)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:235 (cd0cf2eb95b3)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf:228 (28bcaa3d7aee)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:68 (7b1380534606)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:75 (845e564e4e9f)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:82 (3a003f27bf16)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:101 (0469a6b25a36)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:108 (c52770866af8)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:235 (7e0e122b565f)

  - /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf:228 (abd29f16bdc0)

- **Description:** Security group rule does not have a description.

- **Impact:** A minor configuration or best-practice gap with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Add descriptions for all security groups rules

- **References:** AWS-0124



### [low] CVE-2025-14505 in elliptic


- **ID:** 67538c3e1f23

- **Severity:** low — **CVSS:** 2.9 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:P (v4.0)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** elliptic 6.6.1

- **Description:** elliptic: Key handling flaws in Elliptic

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-1240](https://cwe.mitre.org/data/definitions/1240.html), [CVE-2025-14505](https://nvd.nist.gov/vuln/detail/CVE-2025-14505)



### [low] CVE-2025-57349 in messageformat


- **ID:** 75b5b463056e

- **Severity:** low — **CVSS:** 1.7 CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:U (v4.0)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** messageformat 2.3.0

- **Description:** messageformat has a prototype pollution vulnerability

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** upgrade to 3.0.0-beta.0

- **References:** [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html), [CVE-2025-57349](https://nvd.nist.gov/vuln/detail/CVE-2025-57349)



### [low] CVE-2026-3449 in @tootallnate/once


- **ID:** ca94e4765883

- **Severity:** low — **CVSS:** 1.9 CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:P (v4.0)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** @tootallnate/once 1.1.2

- **Description:** @tootallnate/once: @tootallnate/once: Denial of Service due to incorrect control flow scoping with AbortSignal

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** upgrade to 3.0.1, 2.0.1

- **References:** [CWE-705](https://cwe.mitre.org/data/definitions/705.html), [CVE-2026-3449](https://nvd.nist.gov/vuln/detail/CVE-2026-3449)



### [low] DS-0026: Add HEALTHCHECK instruction in your Dockerfile


- **Severity:** low

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Affected locations** (3):

  - /home/MAKEITREAL/targets/juice-shop/Dockerfile (10eab5cdf5b0)

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/Dockerfile (fc2765d47c4c)

  - /home/MAKEITREAL/targets/juice-shop/test/smoke/Dockerfile (275cb75d4ef8)

- **Description:** Add HEALTHCHECK instruction in your Dockerfile

- **Impact:** A minor configuration or best-practice gap with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Add HEALTHCHECK instruction in Dockerfile

- **References:** DS-0026



## Artifacts & Sensitivity Notice


Full PoC scripts, raw exploit request/response bodies, and raw tool output are stored under ``drag0n_run_artifacts/<run_id>/`` and are **NOT included inline** in this report — they can be sensitive. The exploit audit log is append-only, mode ``0600``, and git-ignored.


Artifacts directory: ``drag0n_run_artifacts/juice-src``


_Generated by drag0n 0.0.1_
