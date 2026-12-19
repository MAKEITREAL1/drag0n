# drag0n Scan Report


- **Engagement:** YCTP assessment

- **Target(s):** k9a22b68d4ba21a33bc9a6c9f01bfda82.playat.flagyard.com, yctp.net, alraziuni.edu.ye, ust.edu.ye, localhost

- **Repo paths:** /home/MAKEITREAL/targets/YCTP, /home/MAKEITREAL/targets/juice-shop

- **Images:** node:*, yctp/*:*

- **Run ID:** juice-src2

- **Timestamp:** 2026-12-19T16:47:27+00:00

- **Scan modes/tools:** drag0n_engine.operator, cve-rollup, misconfig-rollup, semgrep, trivy


---


## Executive Summary


- **Total findings:** 73


| Severity | Count |

|----------|-------|

| Critical | 12 |

| High | 32 |

| Medium | 22 |

| Low | 7 |

| Informational | 0 |

| **Total** | **73** |



> Severities are each scanning tool's own rating, not a drag0n judgement. Configuration/hardening findings carry the scanner's hardening rating — a best-practice recommendation, not a confirmed exploitable vulnerability. Only findings with status "validated" have a reproducible, drag0n-confirmed proof.


- **LLM-verified findings:** 0


---


## Fix first — prioritized remediation


> Ordered by what to do first: drag0n-confirmed (validated) issues, then actively-exploited (CISA KEV), then severity and exploitation probability. Each item is one fix; a version upgrade clears all of that version's CVEs at once. This ranks the fixes; it does not re-rate severity.


1. **[critical]** Switch to HTTPS to benefit from TLS security features

2. **[critical]** Set a more restrictive cidr range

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

- **Repo paths:** /home/MAKEITREAL/targets/YCTP, /home/MAKEITREAL/targets/juice-shop

- **Images:** node:*, yctp/*:*



This assessment was produced by drag0n's deterministic pipeline: reconnaissance and asset discovery, finding ranking, targeted hunting, and — where authorized — scope-gated exploit confirmation. All target traffic is routed through a scope-enforcing proxy; a finding is marked validated only when a real, reproducible proof was obtained. Tools used in this run: drag0n_engine.operator, cve-rollup, misconfig-rollup, semgrep, trivy.


Per-finding confidence reflects the detecting tool's own rating or reliability for that check, not a drag0n per-finding computation.


**Scan coverage:** Scanners that ran: semgrep, trivy. All planned scanners for this run completed.


---


## Findings


Sorted critical → informational. PoC/request bodies are sensitive and are NOT included inline; full PoC scripts and raw tool output live in ``drag0n_run_artifacts/<run_id>/`` (see footer).


### Overview by rule


| Rule | Severity | Count |

|------|----------|-------|

| AWS-0054 | Critical | 1 |

| AWS-0104 | Critical | 1 |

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

| AWS-0037 | High | 1 |

| AWS-0052 | High | 1 |

| AWS-0053 | High | 1 |

| AWS-0164 | High | 1 |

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

| AWS-0178 | Medium | 1 |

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

| AWS-0124 | Low | 1 |

| CVE-2025-14505 in elliptic | Low | 1 |

| CVE-2025-57349 in messageformat | Low | 1 |

| CVE-2026-3449 in @tootallnate/once | Low | 1 |

| DS-0026 | Low | 1 |



### [critical] AWS-0054: 5 occurrences — AWS-0054: Listener for application load balancer does not use HTTPS.


- **ID:** 229fdde3dde5

- **Severity:** critical

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** misconfig-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 5 occurrence(s) of misconfiguration AWS-0054 across 5 file(s): /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf, /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf, /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf. Same rule, same fix — apply it at each location.

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Switch to HTTPS to benefit from TLS security features

- **References:** AWS-0054



### [critical] AWS-0104: 15 occurrences — AWS-0104: Security group rule allows unrestricted egress to any IP address.


- **ID:** d4b8e7798403

- **Severity:** critical

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** misconfig-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 15 occurrence(s) of misconfiguration AWS-0104 across 5 file(s): /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf, /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf, /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf. Same rule, same fix — apply it at each location.

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Set a more restrictive cidr range

- **References:** AWS-0104



### [critical] CVE-2023-46233 in crypto-js


- **ID:** 23462a7be1d0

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


- **ID:** 6aeb244eb49f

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


- **ID:** 9f8b8767e8fb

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


- **ID:** 3113401eb1c8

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


- **ID:** a9e7295be3a0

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


- **ID:** 3efc716ff7db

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


- **ID:** b875f6dcddb9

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


- **ID:** 3ca4ebde0532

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


- **ID:** 586717886aa8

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


- **ID:** e18e120e51b2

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



### [high] AWS-0037: 3 occurrences — AWS-0037: File system is not encrypted.


- **ID:** e8dc1f5fcedc

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** misconfig-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 3 occurrence(s) of misconfiguration AWS-0037 across 3 file(s): /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf. Same rule, same fix — apply it at each location.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Enable encryption for EFS

- **References:** AWS-0037



### [high] AWS-0052: 5 occurrences — AWS-0052: Application load balancer is not set to drop invalid headers.


- **ID:** db21c9955083

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** misconfig-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 5 occurrence(s) of misconfiguration AWS-0052 across 5 file(s): /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf, /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf, /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf. Same rule, same fix — apply it at each location.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Set drop_invalid_header_fields to true

- **References:** AWS-0052



### [high] AWS-0053: 5 occurrences — AWS-0053: Load balancer is exposed publicly.


- **ID:** d91e0d4fe503

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** misconfig-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 5 occurrence(s) of misconfiguration AWS-0053 across 5 file(s): /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf, /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf, /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf. Same rule, same fix — apply it at each location.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Switch to an internal load balancer or add a tfsec ignore

- **References:** AWS-0053



### [high] AWS-0164: 5 occurrences — AWS-0164: Subnet associates public IP address.


- **ID:** f3558bc5e1f3

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** misconfig-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 5 occurrence(s) of misconfiguration AWS-0164 across 5 file(s): /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf, /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf, /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf. Same rule, same fix — apply it at each location.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Set the instance to not be publicly accessible

- **References:** AWS-0164



### [high] CVE-2016-1000223 in jws


- **ID:** e46143ef2dbf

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


- **ID:** e2246a2f6bfd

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


- **ID:** 1b3116af24ed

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


- **ID:** 1198dd98446c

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


- **ID:** 01247594149a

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


- **ID:** da2cf5813d92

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


- **ID:** 71e9f71baffd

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


- **ID:** 7bc4e04d114f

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


- **ID:** e776179f39ea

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


- **ID:** d050ba853c03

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


- **ID:** 950154ddd8d1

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


- **ID:** 14c82fb01cb9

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


- **ID:** 4e5c059c1cef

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


- **ID:** cf77ba3ce464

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


- **ID:** 0ff75def109c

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


- **ID:** 37e1e2331cb0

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


- **ID:** c0476f8367e6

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


- **ID:** a5f9d93edce3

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


- **ID:** 8055c2e15cd4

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


- **ID:** fc18d27b2d4d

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


- **ID:** 067519ea00c3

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

  - /home/MAKEITREAL/targets/juice-shop/lib/xml.ts:12 (2f3f95044443)

  - /home/MAKEITREAL/targets/juice-shop/routes/captcha.ts:22 (e45e3567f495)

  - /home/MAKEITREAL/targets/juice-shop/routes/userProfile.ts:65 (8180651f5bd5)

- **Description:** eval()/new Function() on a non-literal executes arbitrary code. Avoid dynamic evaluation; parse data with JSON.parse and dispatch explicitly.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Review the flagged code path; validate/sanitize all user-controlled input and use parameterized queries or safe APIs.

- **References:** [CWE-95](https://cwe.mitre.org/data/definitions/95.html), drag0n-js-eval



### [high] moment 2.0.0 — 3 known CVEs (dependency)


- **ID:** d07e92497e8f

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


- **ID:** 990ef46bf4e5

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


- **ID:** 9fd3810634b7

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


- **ID:** 3671beb0afdc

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



### [medium] AWS-0178: 5 occurrences — AWS-0178: VPC does not have VPC Flow Logs enabled.


- **ID:** 3d220965c001

- **Severity:** medium

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** misconfig-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 5 occurrence(s) of misconfiguration AWS-0178 across 5 file(s): /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf, /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf, /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf. Same rule, same fix — apply it at each location.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Enable flow logs for VPC

- **References:** AWS-0178



### [medium] Assigning to innerHTML/outerHTML with a non-literal value can inject script and cause XSS. Use textContent, or sanitise …


- **Severity:** medium

- **Confidence:** 0.75

- **Status:** candidate

- **Source:** semgrep

- **Affected locations** (2):

  - /home/MAKEITREAL/targets/juice-shop/frontend/src/assets/private/three.js:11375 (7136a77abee4)

  - /home/MAKEITREAL/targets/juice-shop/frontend/src/hacking-instructor/index.ts:126 (61e469e534b6)

- **Description:** Assigning to innerHTML/outerHTML with a non-literal value can inject script and cause XSS. Use textContent, or sanitise the HTML before insertion.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Review the flagged code path and harden the affected logic; validate user-controlled input.

- **References:** [CWE-79](https://cwe.mitre.org/data/definitions/79.html), drag0n-js-innerhtml-assignment



### [medium] CVE-2021-23771 in notevil


- **ID:** 64ffb03d5bed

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


- **ID:** bd3ea9b19e47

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


- **ID:** 80fa93442326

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


- **ID:** 2c0b5b5eed06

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


- **ID:** bf25c06794c1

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


- **ID:** 58ae294cd3b6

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


- **ID:** 9909e0b41cbb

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


- **ID:** eca871b260b3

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


- **ID:** db45ac8519ad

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


- **ID:** 6bea0d280f02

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


- **ID:** ce132cd75d98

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


- **ID:** 7d6ba1909198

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


- **ID:** 161b1f172074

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


- **ID:** 8164d7188b5a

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


- **ID:** 14093cd9b163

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


- **ID:** 654349edf031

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


- **ID:** cb0a8f1aa246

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


- **ID:** f2c603c874ea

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


- **ID:** 096d6c4a2836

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

  - /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/main.tf:126 (57e0acf8dbd4)

  - /home/MAKEITREAL/targets/juice-shop/terraform/main.tf:126 (933ce6faae63)

- **Description:** Log group is not encrypted.

- **Impact:** A minor configuration or best-practice gap with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Enable CMK encryption of CloudWatch Log Groups

- **References:** AWS-0017



### [low] AWS-0124: 35 occurrences — AWS-0124: Security group rule does not have a description.


- **ID:** 2ab32d39240c

- **Severity:** low

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** misconfig-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 35 occurrence(s) of misconfiguration AWS-0124 across 5 file(s): /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_1.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_2.tf, /home/MAKEITREAL/targets/juice-shop/data/static/codefixes/iacLeakedKeyChallenge_3_correct.tf, /home/MAKEITREAL/targets/juice-shop/infrastructure/terraform/networking.tf, /home/MAKEITREAL/targets/juice-shop/terraform/networking.tf. Same rule, same fix — apply it at each location.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Add descriptions for all security groups rules

- **References:** AWS-0124



### [low] CVE-2025-14505 in elliptic


- **ID:** afb089bcd370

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


- **ID:** ed4d0230640d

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


- **ID:** 362ec09dfe6a

- **Severity:** low — **CVSS:** 1.9 CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:P (v4.0)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** @tootallnate/once 1.1.2

- **Description:** @tootallnate/once: @tootallnate/once: Denial of Service due to incorrect control flow scoping with AbortSignal

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** upgrade to 3.0.1, 2.0.1

- **References:** [CWE-705](https://cwe.mitre.org/data/definitions/705.html), [CVE-2026-3449](https://nvd.nist.gov/vuln/detail/CVE-2026-3449)



### [low] DS-0026: 3 occurrences — DS-0026: Add HEALTHCHECK instruction in your Dockerfile


- **ID:** 616cca398a2f

- **Severity:** low

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** misconfig-rollup

- **Location:** /home/MAKEITREAL/targets/juice-shop

- **Description:** drag0n grouped 3 occurrence(s) of misconfiguration DS-0026 across 3 file(s): /home/MAKEITREAL/targets/juice-shop/Dockerfile, /home/MAKEITREAL/targets/juice-shop/infrastructure/Dockerfile, /home/MAKEITREAL/targets/juice-shop/test/smoke/Dockerfile. Same rule, same fix — apply it at each location.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Add HEALTHCHECK instruction in Dockerfile

- **References:** DS-0026



## Artifacts & Sensitivity Notice


Full PoC scripts, raw exploit request/response bodies, and raw tool output are stored under ``drag0n_run_artifacts/<run_id>/`` and are **NOT included inline** in this report — they can be sensitive. The exploit audit log is append-only, mode ``0600``, and git-ignored.


Artifacts directory: ``drag0n_run_artifacts/juice-src2``


_Generated by drag0n 0.0.1_
