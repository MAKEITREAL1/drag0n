# drag0n Scan Report


- **Engagement:** YCTP assessment

- **Target(s):** k9a22b68d4ba21a33bc9a6c9f01bfda82.playat.flagyard.com, yctp.net, alraziuni.edu.ye, ust.edu.ye, localhost

- **Repo paths:** /home/MAKEITREAL/targets/YCTP, /home/MAKEITREAL/targets/juice-shop

- **Images:** node:*, yctp/*:*

- **Run ID:** yctp-src2

- **Timestamp:** 2026-12-19T16:47:32+00:00

- **Scan modes/tools:** drag0n_engine.operator, cve-rollup, misconfig-rollup, semgrep, trivy


---


## Executive Summary


- **Total findings:** 66


| Severity | Count |

|----------|-------|

| Critical | 6 |

| High | 25 |

| Medium | 24 |

| Low | 11 |

| Informational | 0 |

| **Total** | **66** |



> Severities are each scanning tool's own rating, not a drag0n judgement. Configuration/hardening findings carry the scanner's hardening rating — a best-practice recommendation, not a confirmed exploitable vulnerability. Only findings with status "validated" have a reproducible, drag0n-confirmed proof.


- **LLM-verified findings:** 0


---


## Fix first — prioritized remediation


> Ordered by what to do first: drag0n-confirmed (validated) issues, then actively-exploited (CISA KEV), then severity and exploitation probability. Each item is one fix; a version upgrade clears all of that version's CVEs at once. This ranks the fixes; it does not re-rate severity.


1. **[critical]** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it. — clears 7

2. **[critical]** Upgrade PyJWT (currently 2.8.0) to a patched release (see per-CVE fixes) — one upgrade clears these 14 known CVE(s).

3. **[critical]** Upgrade cross-spawn (currently 7.0.6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).

4. **[critical]** Upgrade vite (currently 6.4.3) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).

5. **[high]** Pass values as the second argument to execute(sql, params); never interpolate them into the SQL string. — clears 8

6. **[high]** Review the flagged code path; validate/sanitize all user-controlled input and use parameterized queries or safe APIs. — clears 3

7. **[high]** upgrade to 22.0.0 — clears 2

8. **[high]** upgrade to 5.2.8, 6.2.7, 7.5.14, 8.23.0

9. **[high]** upgrade to 3.5.0

10. **[high]** upgrade to 6.1.0

11. **[high]** upgrade to 5.16.2

12. **[high]** upgrade to 1.2.2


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

| stripe-secret-token | Critical | 1 |

| stripe-secret-token | Critical | 1 |

| stripe-secret-token | Critical | 1 |

| PyJWT 2.8.0 — 14 known CVEs (dependency) | Critical | 1 |

| cross-spawn 7.0.6 — 3 known CVEs (dependency) | Critical | 1 |

| vite 6.4.3 — 6 known CVEs (dependency) | Critical | 1 |

| CVE-2024-1135 in gunicorn | High | 1 |

| CVE-2024-6827 in gunicorn | High | 1 |

| CVE-2026-140009 in ws | High | 1 |

| CVE-2026-144292 in dompurify | High | 1 |

| CVE-2026-41066 in lxml | High | 1 |

| CVE-2026-48804 in python-socketio | High | 1 |

| CVE-2026-93749 in source-map-js | High | 1 |

| DS-0002 | High | 1 |

| KSV-0009 | High | 1 |

| KSV-0010 | High | 1 |

| KSV-0014 | High | 1 |

| KSV-0017 | High | 1 |

| KSV-0118 | High | 1 |

| KSV-0121 | High | 1 |

| drag0n-py-db-execute-interpolation | High | 8 |

| drag0n-py-os-system | High | 1 |

| drag0n-py-pickle-load | High | 1 |

| drag0n-py-subprocess-shell-true | High | 1 |

| drag0n-js-innerhtml-assignment | Medium | 3 |

| CVE-2023-29483 in eventlet | Medium | 1 |

| CVE-2025-58068 in eventlet | Medium | 1 |

| CVE-2025-61765 in python-socketio | Medium | 1 |

| CVE-2026-114603 in opentelemetry-api | Medium | 1 |

| CVE-2026-126360 in opentelemetry-api | Medium | 1 |

| CVE-2026-137194 in protobufjs | Medium | 1 |

| CVE-2026-137201 in semver | Medium | 1 |

| CVE-2026-140391 in dompurify | Medium | 1 |

| DS-0004 | Medium | 2 |

| jwt-token | Medium | 1 |

| jwt-token | Medium | 1 |

| jwt-token | Medium | 1 |

| jwt-token | Medium | 1 |

| KSV-0001 | Medium | 1 |

| KSV-0012 | Medium | 1 |

| KSV-0013 | Medium | 1 |

| KSV-0023 | Medium | 1 |

| KSV-0037 | Medium | 1 |

| KSV-0104 | Medium | 1 |

| KSV-0125 | Medium | 1 |

| CVE-2026-137193 in protobufjs | Low | 1 |

| CVE-2026-27205 in Flask | Low | 1 |

| CVE-2026-27205 in Flask | Low | 1 |

| CVE-2026-27205 in flask | Low | 1 |

| DS-0026 | Low | 1 |

| KSV-0003 | Low | 1 |

| KSV-0004 | Low | 1 |

| KSV-0020 | Low | 1 |

| KSV-0021 | Low | 1 |

| KSV-0030 | Low | 1 |

| KSV-0106 | Low | 1 |



### [critical] Exposed secret: Stripe Secret Key


- **ID:** 91667dc66abe

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP

- **Description:** trivy detected a likely committed secret (Stripe Secret Key) at infrastructure/base_images/sql-dump/app.py:33. The value is redacted from this report; confirm it in the 0600 run artifact, then treat it as compromised.

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it.

- **References:** stripe-secret-token



### [critical] Exposed secret: Stripe Secret Key


- **ID:** 762fab716d58

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP

- **Description:** trivy detected a likely committed secret (Stripe Secret Key) at infrastructure/base_images/sql-dump/app.py:34. The value is redacted from this report; confirm it in the 0600 run artifact, then treat it as compromised.

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it.

- **References:** stripe-secret-token



### [critical] Exposed secret: Stripe Secret Key


- **ID:** ac5c58fbbd57

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP

- **Description:** trivy detected a likely committed secret (Stripe Secret Key) at infrastructure/base_images/sql-dump/app.py:35. The value is redacted from this report; confirm it in the 0600 run artifact, then treat it as compromised.

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it.

- **References:** stripe-secret-token



### [critical] PyJWT 2.8.0 — 14 known CVEs (dependency)


- **ID:** f1880e064880

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/YCTP

- **Description:** drag0n grouped 14 known CVE(s) that trivy/grype report for the dependency PyJWT 2.8.0: 1 critical, 5 high, 7 medium, 1 low. Fixed in: 2.14.0, 2.12.0, 2.13.0, 2.15.0. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (14):

  - CVE-2026-102268 [critical]

  - CVE-2026-102267 [high]

  - CVE-2026-102271 [high]

  - CVE-2026-32597 [high]

  - CVE-2026-48526 [high]

  - GHSA-pxh4-856f-4h89 [high]

  - CVE-2026-101917 [medium]

  - CVE-2026-101918 [medium]

  - CVE-2026-102269 [medium]

  - CVE-2026-102270 [medium]

  - CVE-2026-102275 [medium]

  - CVE-2026-48522 [medium]

  - CVE-2026-48525 [medium]

  - CVE-2026-48524 [low]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade PyJWT (currently 2.8.0) to a patched release (see per-CVE fixes) — one upgrade clears these 14 known CVE(s).



### [critical] cross-spawn 7.0.6 — 3 known CVEs (dependency)


- **ID:** 6ce5cf656b82

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/YCTP

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency cross-spawn 7.0.6: 1 critical, 2 high. Fixed in: 7.1.0, 6.0.7, 7.1.1, 6.0.8. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2026-137199 [critical]

  - CVE-2026-137197 [high]

  - CVE-2026-137198 [high]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade cross-spawn (currently 7.0.6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [critical] vite 6.4.3 — 6 known CVEs (dependency)


- **ID:** 52427203dae6

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** /home/MAKEITREAL/targets/YCTP

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency vite 6.4.3: 1 critical, 1 high, 3 medium, 1 low. Fixed in: 8.3.7, 8.2.5, 8.1.7, 7.3.8, 6.4.6, 8.3.3, 8.2.4, 8.1.6, 7.3.7, 6.4.4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2026-140097 [critical]

  - CVE-2026-112942 [high]

  - CVE-2026-112943 [medium]

  - CVE-2026-112944 [medium]

  - CVE-2026-112946 [medium]

  - CVE-2026-112945 [low]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade vite (currently 6.4.3) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [high] CVE-2024-1135 in gunicorn


- **ID:** 64719ac1ef49

- **Severity:** high — **CVSS:** 8.2 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** gunicorn 21.2.0

- **Description:** python-gunicorn: HTTP Request Smuggling due to improper validation of Transfer-Encoding headers

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 22.0.0

- **References:** [CWE-444](https://cwe.mitre.org/data/definitions/444.html), [CVE-2024-1135](https://nvd.nist.gov/vuln/detail/CVE-2024-1135)



### [high] CVE-2024-6827 in gunicorn


- **ID:** bfdd27a1efff

- **Severity:** high — **CVSS:** 7.5 CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N (v3.0)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** gunicorn 21.2.0

- **Description:** gunicorn: HTTP Request Smuggling in benoitc/gunicorn

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 22.0.0

- **References:** [CWE-444](https://cwe.mitre.org/data/definitions/444.html), [CVE-2024-6827](https://nvd.nist.gov/vuln/detail/CVE-2024-6827)



### [high] CVE-2026-140009 in ws


- **ID:** 506848267730

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** ws 8.21.3

- **Description:** ws: ws: Denial of Service via unbounded Pong response buffering

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 5.2.8, 6.2.7, 7.5.14, 8.23.0

- **References:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CVE-2026-140009](https://nvd.nist.gov/vuln/detail/CVE-2026-140009)



### [high] CVE-2026-144292 in dompurify


- **ID:** 96fad95ca1ac

- **Severity:** high — **CVSS:** 7.6 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N (v4.0)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** dompurify 3.4.17

- **Description:** DOMPurify is a DOM-only cross-site scripting sanitizer for HTML, MathM ...

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 3.5.0

- **References:** [CWE-79](https://cwe.mitre.org/data/definitions/79.html), [CVE-2026-144292](https://nvd.nist.gov/vuln/detail/CVE-2026-144292)



### [high] CVE-2026-41066 in lxml


- **ID:** d90097e333c3

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** lxml 5.3.0

- **Description:** lxml: python: lxml: Information disclosure via untrusted XML input leading to local file read

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 6.1.0

- **References:** [CWE-611](https://cwe.mitre.org/data/definitions/611.html), [CVE-2026-41066](https://nvd.nist.gov/vuln/detail/CVE-2026-41066)



### [high] CVE-2026-48804 in python-socketio


- **ID:** 7aff869ce069

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** python-socketio 5.10.0

- **Description:** socketio: python-socketio: Denial of Service via binary attachment accumulation

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 5.16.2

- **References:** [CWE-770](https://cwe.mitre.org/data/definitions/770.html), [CVE-2026-48804](https://nvd.nist.gov/vuln/detail/CVE-2026-48804)



### [high] CVE-2026-93749 in source-map-js


- **ID:** ae5041af7639

- **Severity:** high — **CVSS:** 8.7 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N (v4.0)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** source-map-js 1.2.1

- **Description:** source-map-js: source-map-js: Denial of Service via malformed indexed source maps

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 1.2.2

- **References:** [CWE-1284](https://cwe.mitre.org/data/definitions/1284.html), [CVE-2026-93749](https://nvd.nist.gov/vuln/detail/CVE-2026-93749)



### [high] DS-0002: 9 occurrences — DS-0002: Specify at least 1 USER command in Dockerfile with non-root user as arg


- **ID:** 8133846c42b7

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** misconfig-rollup

- **Location:** /home/MAKEITREAL/targets/YCTP

- **Description:** drag0n grouped 9 occurrence(s) of misconfiguration DS-0002 across 9 file(s): /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/cis-audit/Dockerfile, /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/digital-forensics/Dockerfile, /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/disk-forensics/Dockerfile, /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/kali-fundamentals/Dockerfile.150mb, /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/kali-fundamentals/Dockerfile.256mb, /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/memory-forensics/Dockerfile (+3 more). Same rule, same fix — apply it at each location.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Add 'USER <non root user name>' line to the Dockerfile

- **References:** DS-0002



### [high] KSV-0009: DaemonSet 'tetragon' should not set 'spec.template.spec.hostNetwork' to true


- **ID:** bf57e770ec6d

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:14

- **Description:** DaemonSet 'tetragon' should not set 'spec.template.spec.hostNetwork' to true

- **Impact:** A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.

- **Remediation:** Do not set 'spec.template.spec.hostNetwork' to true.

- **References:** KSV-0009



### [high] KSV-0010: DaemonSet 'tetragon' should not set 'spec.template.spec.hostPID' to true


- **ID:** 2d91e65a16b4

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:14

- **Description:** DaemonSet 'tetragon' should not set 'spec.template.spec.hostPID' to true

- **Impact:** A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.

- **Remediation:** Do not set 'spec.template.spec.hostPID' to true.

- **References:** KSV-0010



### [high] KSV-0014: Container 'tetragon' of DaemonSet 'tetragon' should set 'securityContext.readOnlyRootFilesystem' to true


- **ID:** 89fbf065a19e

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** Container 'tetragon' of DaemonSet 'tetragon' should set 'securityContext.readOnlyRootFilesystem' to true

- **Impact:** A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.

- **Remediation:** Change 'containers[].securityContext.readOnlyRootFilesystem' to 'true'.

- **References:** KSV-0014



### [high] KSV-0017: Container 'tetragon' of DaemonSet 'tetragon' should set 'securityContext.privileged' to false


- **ID:** f24d1c3656d9

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** Container 'tetragon' of DaemonSet 'tetragon' should set 'securityContext.privileged' to false

- **Impact:** A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.

- **Remediation:** Change 'containers[].securityContext.privileged' to 'false'.

- **References:** KSV-0017



### [high] KSV-0118: daemonset tetragon in kube-system namespace is using the default security context, which allows root privileges


- **ID:** 71e2f45155ad

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:25

- **Description:** daemonset tetragon in kube-system namespace is using the default security context, which allows root privileges

- **Impact:** A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.

- **Remediation:** To enhance security, it is strongly recommended not to rely on the default security context. Instead, it is advisable to explicitly define the required security parameters (such as runAsNonRoot, capabilities, readOnlyRootFilesystem, etc.) within the security context.

- **References:** KSV-0118



### [high] KSV-0121: daemonset tetragon in kube-system namespace shouldn't have volumes set to {"/proc"}


- **ID:** 4b84e7eb7dd0

- **Severity:** high

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:14

- **Description:** daemonset tetragon in kube-system namespace shouldn't have volumes set to {"/proc"}

- **Impact:** A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.

- **Remediation:** Do not Set 'spec.volumes[*].hostPath.path' to any of the disallowed volumes.

- **References:** KSV-0121



### [high] SQL passed to an execute()/executemany() call is built by string interpolation. Concatenating user input into SQL enable…


- **Severity:** high

- **Confidence:** 0.75

- **Status:** candidate

- **Source:** semgrep

- **Affected locations** (8):

  - /home/MAKEITREAL/targets/YCTP/backend/alembic/versions/d7e8f9a0b1c2_rename_weeks_to_modules.py:72 (c297bc04e4fa)

  - /home/MAKEITREAL/targets/YCTP/backend/alembic/versions/d7e8f9a0b1c2_rename_weeks_to_modules.py:87 (9592d69d374c)

  - /home/MAKEITREAL/targets/YCTP/backend/alembic/versions/d7e8f9a0b1c2_rename_weeks_to_modules.py:122 (0d6d47be6b21)

  - /home/MAKEITREAL/targets/YCTP/backend/alembic/versions/d7e8f9a0b1c2_rename_weeks_to_modules.py:139 (9f284ebd4963)

  - /home/MAKEITREAL/targets/YCTP/backend/alembic/versions/profile_full_name_four_part.py:36 (52b9d35c6636)

  - /home/MAKEITREAL/targets/YCTP/backend/alembic/versions/u7_s01_batch0_schema_integrity.py:163 (f734d130ac3d)

  - /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/sql-dump/app.py:84 (77d52aa8e867)

  - /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/sql-dump/app.py:100 (4de52d7ebbb9)

- **Description:** SQL passed to an execute()/executemany() call is built by string interpolation. Concatenating user input into SQL enables SQL injection. Use parameterised queries (cursor.execute(sql, params)).

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Pass values as the second argument to execute(sql, params); never interpolate them into the SQL string.

- **References:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html), drag0n-py-db-execute-interpolation



### [high] os.system() runs a string through the shell; any interpolated value can inject commands. Use subprocess.run([...]) with …


- **ID:** 11eae4391fe5

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** semgrep

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/pipeline-poison/app.py:46

- **Description:** os.system() runs a string through the shell; any interpolated value can inject commands. Use subprocess.run([...]) with an argument list and no shell.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Review the flagged code path; validate/sanitize all user-controlled input and use parameterized queries or safe APIs.

- **References:** [CWE-78](https://cwe.mitre.org/data/definitions/78.html), drag0n-py-os-system



### [high] pickle can execute arbitrary code during deserialization. Never unpickle untrusted data; use JSON or another safe format…


- **ID:** 68e803df134b

- **Severity:** high

- **Confidence:** 0.75

- **Status:** candidate

- **Source:** semgrep

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/pipeline-poison/app.py:163

- **Description:** pickle can execute arbitrary code during deserialization. Never unpickle untrusted data; use JSON or another safe format for external input.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Review the flagged code path; validate/sanitize all user-controlled input and use parameterized queries or safe APIs.

- **References:** [CWE-502](https://cwe.mitre.org/data/definitions/502.html), drag0n-py-pickle-load



### [high] subprocess called with shell=True runs through the shell; interpolated values can inject commands. Pass an argument list…


- **ID:** fa5825b446e5

- **Severity:** high

- **Confidence:** 0.75

- **Status:** candidate

- **Source:** semgrep

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/cucy/app.py:393

- **Description:** subprocess called with shell=True runs through the shell; interpolated values can inject commands. Pass an argument list and drop shell=True.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Review the flagged code path; validate/sanitize all user-controlled input and use parameterized queries or safe APIs.

- **References:** [CWE-78](https://cwe.mitre.org/data/definitions/78.html), drag0n-py-subprocess-shell-true



### [medium] Assigning to innerHTML/outerHTML with a non-literal value can inject script and cause XSS. Use textContent, or sanitise …


- **Severity:** medium

- **Confidence:** 0.75

- **Status:** candidate

- **Source:** semgrep

- **Affected locations** (3):

  - /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/mischenger/static/app.js:455 (64179bef761a)

  - /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/mischenger/static/app.js:583 (b3973c3a2b5f)

  - /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/mischenger/static/app.js:727 (8bd47178a1b5)

- **Description:** Assigning to innerHTML/outerHTML with a non-literal value can inject script and cause XSS. Use textContent, or sanitise the HTML before insertion.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Review the flagged code path and harden the affected logic; validate user-controlled input.

- **References:** [CWE-79](https://cwe.mitre.org/data/definitions/79.html), drag0n-js-innerhtml-assignment



### [medium] CVE-2023-29483 in eventlet


- **ID:** 350a72c19b7c

- **Severity:** medium — **CVSS:** 5.9 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** eventlet 0.33.3

- **Description:** dnspython: denial of service in stub resolver

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 0.35.2

- **References:** [CWE-292](https://cwe.mitre.org/data/definitions/292.html), [CVE-2023-29483](https://nvd.nist.gov/vuln/detail/CVE-2023-29483)



### [medium] CVE-2025-58068 in eventlet


- **ID:** b57091a0c873

- **Severity:** medium — **CVSS:** 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** eventlet 0.33.3

- **Description:** python-eventlet: Eventlet HTTP request smuggling

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 0.40.3

- **References:** [CWE-444](https://cwe.mitre.org/data/definitions/444.html), [CVE-2025-58068](https://nvd.nist.gov/vuln/detail/CVE-2025-58068)



### [medium] CVE-2025-61765 in python-socketio


- **ID:** d6d2f16ecb59

- **Severity:** medium — **CVSS:** 6.4 CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:L (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** python-socketio 5.10.0

- **Description:** python-socketio is a Python implementation of the Socket.IO realtime c ...

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 5.14.0

- **References:** [CWE-502](https://cwe.mitre.org/data/definitions/502.html), [CVE-2025-61765](https://nvd.nist.gov/vuln/detail/CVE-2025-61765)



### [medium] CVE-2026-114603 in opentelemetry-api


- **ID:** 3a3a74352b98

- **Severity:** medium — **CVSS:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** opentelemetry-api 1.45.0

- **Description:** opentelemetry-api: opentelemetry-api: Denial of Service via regular expression backtracking in header parsing

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 1.45.1

- **References:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CVE-2026-114603](https://nvd.nist.gov/vuln/detail/CVE-2026-114603)



### [medium] CVE-2026-126360 in opentelemetry-api


- **ID:** 2b07ea5d05fe

- **Severity:** medium — **CVSS:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** opentelemetry-api 1.45.0

- **Description:** opentelemetry-api: opentelemetry-api: Denial of Service via regular expression backtracking

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 1.45.2

- **References:** [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html), [CVE-2026-126360](https://nvd.nist.gov/vuln/detail/CVE-2026-126360)



### [medium] CVE-2026-137194 in protobufjs


- **ID:** 3c4895d32e45

- **Severity:** medium — **CVSS:** 6.9 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N (v4.0)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** protobufjs 7.6.5

- **Description:** protobufjs: Unbounded recursion in Any.fromObject conversion

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 8.8.0, 7.6.6

- **References:** [CWE-674](https://cwe.mitre.org/data/definitions/674.html), [CVE-2026-137194](https://nvd.nist.gov/vuln/detail/CVE-2026-137194)



### [medium] CVE-2026-137201 in semver


- **ID:** bcdce85be171

- **Severity:** medium — **CVSS:** 6.2 CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** semver 6.3.1

- **Description:** node-semver is the semver parser for node. Prior to versions 5.7.3, 6. ...

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 5.7.3, 6.3.2, 7.8.6

- **References:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CVE-2026-137201](https://nvd.nist.gov/vuln/detail/CVE-2026-137201)



### [medium] CVE-2026-140391 in dompurify


- **ID:** 862fb06af8fa

- **Severity:** medium — **CVSS:** 5.1 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N (v4.0)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** dompurify 3.4.17

- **Description:** DOMPurify before 3.4.18 contains a SAFE_FOR_TEMPLATES bypass that allo ...

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 3.4.18

- **References:** [CWE-79](https://cwe.mitre.org/data/definitions/79.html), [CVE-2026-140391](https://nvd.nist.gov/vuln/detail/CVE-2026-140391)



### [medium] DS-0004: Port 22 should not be exposed in Dockerfile


- **Severity:** medium

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Affected locations** (2):

  - /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/cis-audit/Dockerfile:11 (fe58d0a96011)

  - /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/server-hardening/Dockerfile:11 (604798258d1c)

- **Description:** Port 22 should not be exposed in Dockerfile

- **Impact:** A configuration/hardening finding that weakens best-practice posture or could aid a larger attack. Not a directly exploitable vulnerability on its own.

- **Remediation:** Remove 'EXPOSE 22' statement from the Dockerfile

- **References:** DS-0004



### [medium] Exposed secret: JWT token


- **ID:** 5bb897543eaf

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP

- **Description:** trivy detected a likely committed secret (JWT token) at backend/curriculum/room_metadata/jwt-security.json:36. The value is redacted from this report; confirm it in the 0600 run artifact, then treat it as compromised.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it.

- **References:** jwt-token



### [medium] Exposed secret: JWT token


- **ID:** 220408337b0f

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP

- **Description:** trivy detected a likely committed secret (JWT token) at backend/curriculum/room_metadata/jwt-security.json:37. The value is redacted from this report; confirm it in the 0600 run artifact, then treat it as compromised.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it.

- **References:** jwt-token



### [medium] Exposed secret: JWT token


- **ID:** b18faf06e399

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP

- **Description:** trivy detected a likely committed secret (JWT token) at curriculum/room_metadata/jwt-security.json:29. The value is redacted from this report; confirm it in the 0600 run artifact, then treat it as compromised.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it.

- **References:** jwt-token



### [medium] Exposed secret: JWT token


- **ID:** fa3d8a01c624

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP

- **Description:** trivy detected a likely committed secret (JWT token) at frontend/src/data/curriculum-data.ts:4724. The value is redacted from this report; confirm it in the 0600 run artifact, then treat it as compromised.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Rotate/revoke the exposed credential now, remove it from the code and from version-control history, and load it from a secret manager or environment variable instead of committing it.

- **References:** jwt-token



### [medium] KSV-0001: Container 'tetragon' of DaemonSet 'tetragon' should set 'securityContext.allowPrivilegeEscalation' to false


- **ID:** efb51c629175

- **Severity:** medium

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** Container 'tetragon' of DaemonSet 'tetragon' should set 'securityContext.allowPrivilegeEscalation' to false

- **Impact:** A configuration/hardening finding that weakens best-practice posture or could aid a larger attack. Not a directly exploitable vulnerability on its own.

- **Remediation:** Set 'set containers[].securityContext.allowPrivilegeEscalation' to 'false'.

- **References:** KSV-0001



### [medium] KSV-0012: Container 'tetragon' of DaemonSet 'tetragon' should set 'securityContext.runAsNonRoot' to true


- **ID:** 6b3cb46c881c

- **Severity:** medium

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** Container 'tetragon' of DaemonSet 'tetragon' should set 'securityContext.runAsNonRoot' to true

- **Impact:** A configuration/hardening finding that weakens best-practice posture or could aid a larger attack. Not a directly exploitable vulnerability on its own.

- **Remediation:** Set 'containers[].securityContext.runAsNonRoot' to true.

- **References:** KSV-0012



### [medium] KSV-0013: Container 'tetragon' of DaemonSet 'tetragon' should specify an image tag


- **ID:** 1795a3c47627

- **Severity:** medium

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** Container 'tetragon' of DaemonSet 'tetragon' should specify an image tag

- **Impact:** A configuration/hardening finding that weakens best-practice posture or could aid a larger attack. Not a directly exploitable vulnerability on its own.

- **Remediation:** Use a specific container image tag that is not 'latest'.

- **References:** KSV-0013



### [medium] KSV-0023: DaemonSet 'tetragon' should not set 'spec.template.volumes.hostPath'


- **ID:** 175145bede07

- **Severity:** medium

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:14

- **Description:** DaemonSet 'tetragon' should not set 'spec.template.volumes.hostPath'

- **Impact:** A configuration/hardening finding that weakens best-practice posture or could aid a larger attack. Not a directly exploitable vulnerability on its own.

- **Remediation:** Do not set 'spec.volumes[*].hostPath'.

- **References:** KSV-0023



### [medium] KSV-0037: DaemonSet 'tetragon' should not be set with 'kube-system' namespace


- **ID:** c75895259aef

- **Severity:** medium

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:14

- **Description:** DaemonSet 'tetragon' should not be set with 'kube-system' namespace

- **Impact:** A configuration/hardening finding that weakens best-practice posture or could aid a larger attack. Not a directly exploitable vulnerability on its own.

- **Remediation:** Deploy the user resources into a designated namespace which is not kube-system.

- **References:** KSV-0037



### [medium] KSV-0104: container "tetragon" of daemonset "tetragon" in "kube-system" namespace should specify a seccomp profile


- **ID:** 754365ce7741

- **Severity:** medium

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** container "tetragon" of daemonset "tetragon" in "kube-system" namespace should specify a seccomp profile

- **Impact:** A configuration/hardening finding that weakens best-practice posture or could aid a larger attack. Not a directly exploitable vulnerability on its own.

- **Remediation:** Specify seccomp either by annotation or by seccomp profile type having allowed values as per pod security standards

- **References:** KSV-0104



### [medium] KSV-0125: Container tetragon in daemonset tetragon (namespace: kube-system) uses an image from an untrusted registry.


- **ID:** 23a4e7a8fb1a

- **Severity:** medium

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** Container tetragon in daemonset tetragon (namespace: kube-system) uses an image from an untrusted registry.

- **Impact:** A configuration/hardening finding that weakens best-practice posture or could aid a larger attack. Not a directly exploitable vulnerability on its own.

- **Remediation:** Use images from trusted registries.

- **References:** KSV-0125



### [low] CVE-2026-137193 in protobufjs


- **ID:** 812851f0dc7c

- **Severity:** low — **CVSS:** 3.7 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** protobufjs 7.6.5

- **Description:** protobufjs: Malformed protobuf input can be decoded across field and message boundaries

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** upgrade to 8.8.0, 7.6.6

- **References:** [CWE-130](https://cwe.mitre.org/data/definitions/130.html), [CVE-2026-137193](https://nvd.nist.gov/vuln/detail/CVE-2026-137193)



### [low] CVE-2026-27205 in Flask


- **ID:** 7008df150716

- **Severity:** low — **CVSS:** 4.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** Flask 3.0.0

- **Description:** flask: Flask: Information disclosure via improper caching of session data

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** upgrade to 3.1.3

- **References:** [CWE-524](https://cwe.mitre.org/data/definitions/524.html), [CVE-2026-27205](https://nvd.nist.gov/vuln/detail/CVE-2026-27205)



### [low] CVE-2026-27205 in Flask


- **ID:** 0750435c77b1

- **Severity:** low — **CVSS:** 4.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** Flask 3.0.3

- **Description:** flask: Flask: Information disclosure via improper caching of session data

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** upgrade to 3.1.3

- **References:** [CWE-524](https://cwe.mitre.org/data/definitions/524.html), [CVE-2026-27205](https://nvd.nist.gov/vuln/detail/CVE-2026-27205)



### [low] CVE-2026-27205 in flask


- **ID:** b7f852afcabd

- **Severity:** low — **CVSS:** 4.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N (v3.1)

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** trivy

- **Location:** flask 3.1.1

- **Description:** flask: Flask: Information disclosure via improper caching of session data

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** upgrade to 3.1.3

- **References:** [CWE-524](https://cwe.mitre.org/data/definitions/524.html), [CVE-2026-27205](https://nvd.nist.gov/vuln/detail/CVE-2026-27205)



### [low] DS-0026: Add HEALTHCHECK instruction in your Dockerfile


- **ID:** d8efee657dee

- **Severity:** low

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/base_images/web-base.Dockerfile

- **Description:** Add HEALTHCHECK instruction in your Dockerfile

- **Impact:** A minor configuration or best-practice gap with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Add HEALTHCHECK instruction in Dockerfile

- **References:** DS-0026



### [low] KSV-0003: Container 'tetragon' of DaemonSet 'tetragon' should add 'ALL' to 'securityContext.capabilities.drop'


- **ID:** 2e19cee5f4d8

- **Severity:** low

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** Container 'tetragon' of DaemonSet 'tetragon' should add 'ALL' to 'securityContext.capabilities.drop'

- **Impact:** A minor configuration or best-practice gap with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Add 'ALL' to containers[].securityContext.capabilities.drop.

- **References:** KSV-0003



### [low] KSV-0004: Container 'tetragon' of 'daemonset' 'tetragon' in 'kube-system' namespace should set securityContext.capabilities.drop


- **ID:** fa1c9921126f

- **Severity:** low

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** Container 'tetragon' of 'daemonset' 'tetragon' in 'kube-system' namespace should set securityContext.capabilities.drop

- **Impact:** A minor configuration or best-practice gap with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Specify at least one unneeded capability in 'containers[].securityContext.capabilities.drop'

- **References:** KSV-0004



### [low] KSV-0020: Container 'tetragon' of DaemonSet 'tetragon' should set 'securityContext.runAsUser' > 10000


- **ID:** 80d04ed9bf9c

- **Severity:** low

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** Container 'tetragon' of DaemonSet 'tetragon' should set 'securityContext.runAsUser' > 10000

- **Impact:** A minor configuration or best-practice gap with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Set 'containers[].securityContext.runAsUser' to an integer > 10000.

- **References:** KSV-0020



### [low] KSV-0021: Container 'tetragon' of DaemonSet 'tetragon' should set 'securityContext.runAsGroup' > 10000


- **ID:** 39c1a09106ae

- **Severity:** low

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** Container 'tetragon' of DaemonSet 'tetragon' should set 'securityContext.runAsGroup' > 10000

- **Impact:** A minor configuration or best-practice gap with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Set 'containers[].securityContext.runAsGroup' to an integer > 10000.

- **References:** KSV-0021



### [low] KSV-0030: Either Pod or Container should set 'securityContext.seccompProfile.type' to 'RuntimeDefault'


- **ID:** c43699e43fd1

- **Severity:** low

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** Either Pod or Container should set 'securityContext.seccompProfile.type' to 'RuntimeDefault'

- **Impact:** A minor configuration or best-practice gap with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Set 'spec.securityContext.seccompProfile.type', 'spec.containers[*].securityContext.seccompProfile' and 'spec.initContainers[*].securityContext.seccompProfile' to 'RuntimeDefault' or undefined.

- **References:** KSV-0030



### [low] KSV-0106: container should drop all


- **ID:** c0b28bfd05da

- **Severity:** low

- **Confidence:** 0.85

- **Status:** candidate

- **Source:** trivy

- **Location:** /home/MAKEITREAL/targets/YCTP/infrastructure/tetragon/tetragon.yaml:30

- **Description:** container should drop all

- **Impact:** A minor configuration or best-practice gap with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Set 'spec.containers[*].securityContext.capabilities.drop' to 'ALL' and only add 'NET_BIND_SERVICE' to 'spec.containers[*].securityContext.capabilities.add'.

- **References:** KSV-0106



## Artifacts & Sensitivity Notice


Full PoC scripts, raw exploit request/response bodies, and raw tool output are stored under ``drag0n_run_artifacts/<run_id>/`` and are **NOT included inline** in this report — they can be sensitive. The exploit audit log is append-only, mode ``0600``, and git-ignored.


Artifacts directory: ``drag0n_run_artifacts/yctp-src2``


_Generated by drag0n 0.0.1_
