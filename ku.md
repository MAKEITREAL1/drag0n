# drag0n Scan Report


- **Engagement:** 0dcec37e9e0e

- **Target(s):** kuraimibank.com

- **Run ID:** 0dcec37e9e0e

- **Timestamp:** 2026-12-20T16:40:27+00:00

- **Scan modes/tools:** drag0n_engine.operator, cve-rollup, email-dns, httpx, nuclei, portscan, subdomains, targeted-validation


---


## Executive Summary


- **Total findings:** 82


| Severity | Count |

|----------|-------|

| Critical | 1 |

| High | 0 |

| Medium | 0 |

| Low | 1 |

| Informational | 80 |

| **Total** | **82** |



> Severities are each scanning tool's own rating, not a drag0n judgement. Configuration/hardening findings carry the scanner's hardening rating — a best-practice recommendation, not a confirmed exploitable vulnerability. Only findings with status "validated" have a reproducible, drag0n-confirmed proof.


> ⚠ **Priority:** **1** with high exploitation probability (EPSS ≥ 0.5)


- **LLM-verified findings:** 0


---


## Fix first — prioritized remediation


> Ordered by what to do first: drag0n-confirmed (validated) issues, then actively-exploited (CISA KEV), then severity and exploitation probability. Each item is one fix; a version upgrade clears all of that version's CVEs at once. This ranks the fixes; it does not re-rate severity.


1. **[critical · EPSS 0.70]** Upgrade nginx beyond 1.26.2 to a fixed release — one upgrade clears these 32 known CVE(s). Verify applicability against the specific deployment. — clears 32 (affects: www.kuraimibank.com)

2. **[low]** Purchase or generate a new SSL/TLS certificate to replace the existing one. (affects: www.kuraimibank.com)


---


## Scope & Methodology


- **Target(s):** kuraimibank.com



This assessment was produced by drag0n's deterministic pipeline: reconnaissance and asset discovery, finding ranking, targeted hunting, and — where authorized — scope-gated exploit confirmation. All target traffic is routed through a scope-enforcing proxy; a finding is marked validated only when a real, reproducible proof was obtained. Tools used in this run: drag0n_engine.operator, cve-rollup, email-dns, httpx, nuclei, portscan, subdomains, targeted-validation.


Per-finding confidence reflects the detecting tool's own rating or reliability for that check, not a drag0n per-finding computation.


**Subdomain discovery.** The probe set was expanded with subdomains discovered passively (DNS resolution of common names and, when online, certificate-transparency records). Only hosts that resolved **and** fell within the authorized scope were probed; no speculative or out-of-scope host was contacted.


**Scan coverage:** Scanners that ran: subdomains, cert-san, portscan, httpx, banner, nuclei. All planned scanners ran, but coverage was reduced on some hosts (see below).


> ⚠ **Access interference — the following host(s) blocked or rate-limited the scanner during this run, so their coverage is INCOMPLETE:**
>

> - `imap.kuraimibank.com` — rate-limited (HTTP 429 Too Many Requests)

> - `smtp.kuraimibank.com` — rate-limited (HTTP 429 Too Many Requests)

>
> The target's firewall or rate-limiter returned block/challenge responses instead of normal content, so version headers and services for these hosts may be hidden — a service whose version correlated to CVEs in an unblocked scan can simply vanish here. This is itself a result — a control is active — not evidence the host is clean. Re-test after coordinating an allowlist for the testing source, or by throttling and spacing out requests; drag0n can label its probes with an identifying User-Agent or header (--scan-ua / --scan-header) for an authorized client to allowlist — it identifies the scan, it does not bypass the control. Do not read the reduced findings as a safer target.


---


## Findings


Sorted critical → informational. PoC/request bodies are sensitive and are NOT included inline; full PoC scripts and raw tool output live in ``drag0n_run_artifacts/<run_id>/`` (see footer).


### Overview by rule


| Rule | Severity | Count |

|------|----------|-------|

| nginx 1.26.2 — 32 known CVEs for this version | Critical | 1 |

| Expired SSL Certificate | Low | 1 |

| 301 Moved Permanently | Informational | 1 |

| DKIM Record - Detection | Informational | 1 |

| DKIM Record - Detection | Informational | 1 |

| DNS DMARC - Detect | Informational | 1 |

| DNS SaaS Service Detection | Informational | 1 |

| DNS SaaS Service Detection | Informational | 1 |

| DNS SaaS Service Detection | Informational | 1 |

| DNS SaaS Service Detection | Informational | 1 |

| DNS TXT Record Detected | Informational | 1 |

| DNS TXT Record Detected | Informational | 1 |

| DNS TXT Record Detected | Informational | 1 |

| Detect SSL Certificate Issuer | Informational | 1 |

| Detect SSL Certificate Issuer | Informational | 1 |

| Email Service Detector | Informational | 1 |

| Email Service Detector | Informational | 1 |

| Email Service Detector | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| HTTP Missing Security Headers | Informational | 1 |

| Host in scope via cert SAN: kuraimibank.com | Informational | 1 |

| Live host: http://ftp.kuraimibank.com | Informational | 1 |

| Live host: http://imap.kuraimibank.com | Informational | 1 |

| Live host: http://smtp.kuraimibank.com | Informational | 1 |

| Live host: http://test.kuraimibank.com | Informational | 1 |

| MX Record Detection | Informational | 1 |

| MX Record Detection | Informational | 1 |

| MX Record Detection | Informational | 1 |

| NS Record Detection | Informational | 1 |

| NS Record Detection | Informational | 1 |

| NS Record Detection | Informational | 1 |

| NS Record Detection | Informational | 1 |

| Nginx End-of-Life - Detect | Informational | 1 |

| No DMARC record observed — ftp.kuraimibank.com | Informational | 1 |

| No DMARC record observed — www.kuraimibank.com | Informational | 1 |

| Open port 443/tcp on kuraimibank.com | Informational | 1 |

| Open port 53/tcp on imap.kuraimibank.com | Informational | 1 |

| Open port 53/tcp on kuraimibank.com | Informational | 1 |

| Open port 53/tcp on smtp.kuraimibank.com | Informational | 1 |

| Open port 993/tcp on imap.kuraimibank.com | Informational | 1 |

| Open port 995/tcp on imap.kuraimibank.com | Informational | 1 |

| Redirecting to https://kuraimibank.com/ar | Informational | 1 |

| SPF Record - Detection | Informational | 1 |

| SPF Record - Detection | Informational | 1 |

| SPF Record - Detection | Informational | 1 |

| SRV Record Service - Detect | Informational | 1 |

| SSL DNS Names | Informational | 1 |

| SSL DNS Names | Informational | 1 |

| Subdomain in scope: ftp.kuraimibank.com | Informational | 1 |

| Subdomain in scope: imap.kuraimibank.com | Informational | 1 |

| Subdomain in scope: smtp.kuraimibank.com | Informational | 1 |

| Subdomain in scope: test.kuraimibank.com | Informational | 1 |

| Subdomain in scope: www.kuraimibank.com | Informational | 1 |

| TLS Version - Detect | Informational | 1 |

| TLS Version - Detect | Informational | 1 |

| TLS Version - Detect | Informational | 1 |

| TLS Version - Detect | Informational | 1 |

| Targeted validation summary | Informational | 1 |

| Wappalyzer Technology Detection | Informational | 1 |

| Wappalyzer Technology Detection | Informational | 1 |

| Wappalyzer Technology Detection | Informational | 1 |

| ftp.kuraimibank.com shares IP 78.141.224.28 with kuraimibank.com (same open ports) | Informational | 1 |

| test.kuraimibank.com shares IP 78.141.224.28 with kuraimibank.com (same open ports) | Informational | 1 |

| www.kuraimibank.com shares IP 78.141.224.28 with kuraimibank.com (same open ports) | Informational | 1 |



### [critical] nginx 1.26.2 — 32 known CVEs for this version


- **ID:** b1cfb4be07b7

- **Severity:** critical

- **Confidence:** 0.60

- **EPSS (exploitation probability):** 0.70 (70%)

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** nginx 1.26.2

- **Description:** drag0n grouped 32 version-based CVE candidate(s) that grype reports for nginx 1.26.2 (disclosed on www.kuraimibank.com): 7 critical, 8 high, 17 medium. 1 with EPSS ≥ 0.50 (high exploitation probability). This is ONE version match expanded to its CVE list — a candidate lead, not that many confirmed vulnerabilities. Upgrading the component clears them together.

- **Known CVEs for this version** (32):

  - CVE-2026-123007 [critical] — EPSS 0.49

  - CVE-2026-123633 [critical] — EPSS 0.24

  - CVE-2026-123634 [critical] — EPSS 0.18

  - CVE-2026-121810 [critical] — EPSS 0.17

  - CVE-2026-113425 [critical] — EPSS 0.15

  - CVE-2026-42533 [critical] — EPSS 0.07

  - CVE-2026-15176 [critical] — EPSS 0.01

  - CVE-2026-42945 [high] — EPSS 0.70

  - CVE-2026-27654 [high] — EPSS 0.31

  - CVE-2026-27651 [high] — EPSS 0.01

  - CVE-2026-42946 [high] — EPSS 0.01

  - CVE-2026-32647 [high] — EPSS 0.01

  - CVE-2026-60005 [high] — EPSS 0.01

  - CVE-2026-56434 [high] — EPSS 0.01

  - CVE-2026-1642 [high] — EPSS 0.00

  - CVE-2025-23419 [medium] — EPSS 0.03

  - CVE-2026-141133 [medium] — EPSS 0.02

  - CVE-2026-137663 [medium] — EPSS 0.01

  - CVE-2026-141132 [medium] — EPSS 0.01

  - CVE-2026-27784 [medium] — EPSS 0.01

  - CVE-2026-141128 [medium] — EPSS 0.01

  - CVE-2026-141135 [medium] — EPSS 0.01

  - CVE-2026-42934 [medium] — EPSS 0.01

  - CVE-2026-40701 [medium] — EPSS 0.01

  - CVE-2026-48142 [medium] — EPSS 0.01

  - CVE-2026-120967 [medium] — EPSS 0.00

  - CVE-2026-97629 [medium] — EPSS 0.00

  - CVE-2025-53859 [medium] — EPSS 0.00

  - CVE-2026-141138 [medium] — EPSS 0.00

  - CVE-2026-40460 [medium] — EPSS 0.00

  - CVE-2026-95101 [medium] — EPSS 0.00

  - CVE-2026-28753 [medium] — EPSS 0.00

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade nginx beyond 1.26.2 to a fixed release — one upgrade clears these 32 known CVE(s). Verify applicability against the specific deployment.



### [low] Expired SSL Certificate


- **ID:** 6784b47a6ffe

- **Severity:** low

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.kuraimibank.com:443

- **Description:** After an SSL certificate expires, you will no longer be able to communicate over a secure, encrypted HTTPS connection.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Purchase or generate a new SSL/TLS certificate to replace the existing one.




### [informational] 301 Moved Permanently


- **ID:** 0f3d3d2594a1

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** httpx

- **Location:** https://www.kuraimibank.com

- **Description:** httpx probe: server: nginx/1.26.2; tech: Nginx:1.26.2; status: 301

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



### [informational] DKIM Record - Detection


- **ID:** 048ea8ec4ea7

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 11744
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;selector1._domainkey.kuraimibank.com.	IN	 TXT


- **Description:** A DKIM (DomainKeys Identified Mail) TXT record was detected. DKIM is an email authentication method that allows the receiver to check that an email claimed to have come from a specific domain was indeed authorized by the owner of that domain.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 11744
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;selector1._domainkey.kuraimibank.com.	IN	 TXT

;; ANSWER SECTION:
selector1._domainkey.kuraimibank.com.	3600	IN	CNAME	selector1-kuraimibank-com._domainkey.kuraimibank.onmicrosoft.com.
selector1-kuraimibank-com._domainkey.kuraimibank.onmicrosoft.com.	3600	IN	TXT	"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAt+lCGZfH/XLRYG/FGGSVu2+aO5LLIx/lbdymwhmD1LlMsViVeDMbL31Y/c3wqr21uV/VgEvNQ5IMVZklzy12lAJ7jiivKYG28jxra1SPeGFySGbRqiuxwHyY3G9AKA706PWj4vwywnfpeXpZ2Jt9DRx2qayZbnTsIa7/PiTKyQ1tBvsEKlUijDOOC6scBsDAE" "EnOQ9/TEd0HCL+GYjx60RQx0l5/juJhpFsWGS1UTpCQL4ykGbBD9MgNuf9UnbhXSi1aMKVKJr3HKCjDgVjxeJ+RaT4ckJudbO29J1YlCOQtG46BAl910W062uk320Zo0e7Nky9y0b3RJoj9CKh1+QIDAQAB;"

;; AUTHORITY SECTION:
kuraimibank.com.	2206	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	2206	IN	NS	ns77.domaincontrol.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] DKIM Record - Detection


- **ID:** dfde320e8ce3

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 26787
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;selector2._domainkey.kuraimibank.com.	IN	 TXT


- **Description:** A DKIM (DomainKeys Identified Mail) TXT record was detected. DKIM is an email authentication method that allows the receiver to check that an email claimed to have come from a specific domain was indeed authorized by the owner of that domain.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 26787
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;selector2._domainkey.kuraimibank.com.	IN	 TXT

;; ANSWER SECTION:
selector2._domainkey.kuraimibank.com.	3600	IN	CNAME	selector2-kuraimibank-com._domainkey.kuraimibank.onmicrosoft.com.
selector2-kuraimibank-com._domainkey.kuraimibank.onmicrosoft.com.	3600	IN	TXT	"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArULqs47tYXhKF/L8Uk1UYHnbBp0/qMnryAENX+Fjjv/q0ErU2k8+abPPxI4szIFhpJRVIOZonMHwA2x0xsBATfCUO+zsmbci9JmpbDQ/UqpvzFlKm8FXxYetCZ2uAd+Xi3md846T30/w/4sc9bNSYxqjkdbL+0OFdOmzgZi+SyJv9TuyC1A6BfjWkWLYJRoJ2" "ZK8vqcCrkGaoCkx34jf0aRvNYI8EVNiYcOKMhbYHpxPilUmOoRG1KyX3kf3JhYoXJScaNDrdGFNAbS7tU53B702RWF19zxKS5ZdFjy2Q5cJh6D6lCkQouj7VkUvTZxDoj07ZNV5TWZDBg3pfXu3bQIDAQAB;"

;; AUTHORITY SECTION:
kuraimibank.com.	2207	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	2207	IN	NS	ns77.domaincontrol.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] DNS DMARC - Detect


- **ID:** efc5d3dabf0c

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 51880
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;_dmarc.kuraimibank.com.	IN	 TXT


- **Description:** DNS DMARC information was detected.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 51880
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;_dmarc.kuraimibank.com.	IN	 TXT

;; ANSWER SECTION:
_dmarc.kuraimibank.com.	3600	IN	TXT	"v=DMARC1; p=quarantine; pct=100"

;; AUTHORITY SECTION:
kuraimibank.com.	2204	IN	NS	ns77.domaincontrol.com.
kuraimibank.com.	2204	IN	NS	ns78.domaincontrol.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] DNS SaaS Service Detection


- **ID:** 0296d6e5f909

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 42210
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;ftp.kuraimibank.com.	IN	 CNAME


- **Description:** A CNAME DNS record was discovered

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 42210
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 1

;; QUESTION SECTION:
;ftp.kuraimibank.com.	IN	 CNAME

;; ANSWER SECTION:
ftp.kuraimibank.com.	200	IN	CNAME	kuraimibank.com.

;; AUTHORITY SECTION:
kuraimibank.com.	1465	IN	NS	ns77.domaincontrol.com.
kuraimibank.com.	1465	IN	NS	ns78.domaincontrol.com.

;; ADDITIONAL SECTION:
kuraimibank.com.	500	IN	A	78.141.224.28


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] DNS SaaS Service Detection


- **ID:** 2f4d9b308aa7

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 1864
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;smtp.kuraimibank.com.	IN	 CNAME


- **Description:** A CNAME DNS record was discovered

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 1864
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;smtp.kuraimibank.com.	IN	 CNAME

;; ANSWER SECTION:
smtp.kuraimibank.com.	1441	IN	CNAME	smtp.secureserver.net.

;; AUTHORITY SECTION:
smtp.secureserver.net.	85828	IN	NS	cns4.secureserver.net.
smtp.secureserver.net.	85828	IN	NS	cns3.secureserver.net.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] DNS SaaS Service Detection


- **ID:** 6d8e64fd997d

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 49796
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;imap.kuraimibank.com.	IN	 CNAME


- **Description:** A CNAME DNS record was discovered

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 49796
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;imap.kuraimibank.com.	IN	 CNAME

;; ANSWER SECTION:
imap.kuraimibank.com.	645	IN	CNAME	imap.secureserver.net.

;; AUTHORITY SECTION:
kuraimibank.com.	897	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	897	IN	NS	ns77.domaincontrol.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] DNS SaaS Service Detection


- **ID:** fb304592994d

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 38385
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;www.kuraimibank.com.	IN	 CNAME


- **Description:** A CNAME DNS record was discovered

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 38385
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 1

;; QUESTION SECTION:
;www.kuraimibank.com.	IN	 CNAME

;; ANSWER SECTION:
www.kuraimibank.com.	2820	IN	CNAME	kuraimibank.com.

;; AUTHORITY SECTION:
kuraimibank.com.	2635	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	2635	IN	NS	ns77.domaincontrol.com.

;; ADDITIONAL SECTION:
kuraimibank.com.	368	IN	A	78.141.224.28


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] DNS TXT Record Detected


- **ID:** 19a440c6605e

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 21296
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;ftp.kuraimibank.com.	IN	 TXT


- **Description:** A DNS TXT record was detected. The TXT record lets a domain admin leave notes on a DNS server.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 21296
;; flags: qr rd ra; QUERY: 1, ANSWER: 5, AUTHORITY: 2, ADDITIONAL: 1

;; QUESTION SECTION:
;ftp.kuraimibank.com.	IN	 TXT

;; ANSWER SECTION:
ftp.kuraimibank.com.	200	IN	CNAME	kuraimibank.com.
kuraimibank.com.	2859	IN	TXT	"v=spf1 include:spf.protection.outlook.com -all"
kuraimibank.com.	2859	IN	TXT	"google-site-verification=DF7ugtJIzrFRUP3BKGe5CVR4wPVvoidpwy5qDhR3pag"
kuraimibank.com.	2859	IN	TXT	"test123123"
kuraimibank.com.	2859	IN	TXT	"cisco-ci-domain-verification=e9c95c1ebc97ad8c2c737f568acbd4f3722e6abf92d38252af6283f4e17cca5"

;; AUTHORITY SECTION:
kuraimibank.com.	1465	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	1465	IN	NS	ns77.domaincontrol.com.

;; ADDITIONAL SECTION:
kuraimibank.com.	500	IN	A	78.141.224.28


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] DNS TXT Record Detected


- **ID:** 35b1fa137fcc

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 8643
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;kuraimibank.com.	IN	 TXT


- **Description:** A DNS TXT record was detected. The TXT record lets a domain admin leave notes on a DNS server.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 8643
;; flags: qr rd ra; QUERY: 1, ANSWER: 4, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;kuraimibank.com.	IN	 TXT

;; ANSWER SECTION:
kuraimibank.com.	3600	IN	TXT	"cisco-ci-domain-verification=e9c95c1ebc97ad8c2c737f568acbd4f3722e6abf92d38252af6283f4e17cca5"
kuraimibank.com.	3600	IN	TXT	"v=spf1 include:spf.protection.outlook.com -all"
kuraimibank.com.	3600	IN	TXT	"google-site-verification=DF7ugtJIzrFRUP3BKGe5CVR4wPVvoidpwy5qDhR3pag"
kuraimibank.com.	3600	IN	TXT	"test123123"

;; AUTHORITY SECTION:
kuraimibank.com.	2206	IN	NS	ns77.domaincontrol.com.
kuraimibank.com.	2206	IN	NS	ns78.domaincontrol.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] DNS TXT Record Detected


- **ID:** b9b1635fb6fd

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 30996
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;www.kuraimibank.com.	IN	 TXT


- **Description:** A DNS TXT record was detected. The TXT record lets a domain admin leave notes on a DNS server.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 30996
;; flags: qr rd ra; QUERY: 1, ANSWER: 5, AUTHORITY: 2, ADDITIONAL: 1

;; QUESTION SECTION:
;www.kuraimibank.com.	IN	 TXT

;; ANSWER SECTION:
www.kuraimibank.com.	2821	IN	CNAME	kuraimibank.com.
kuraimibank.com.	329	IN	TXT	"google-site-verification=DF7ugtJIzrFRUP3BKGe5CVR4wPVvoidpwy5qDhR3pag"
kuraimibank.com.	329	IN	TXT	"test123123"
kuraimibank.com.	329	IN	TXT	"cisco-ci-domain-verification=e9c95c1ebc97ad8c2c737f568acbd4f3722e6abf92d38252af6283f4e17cca5"
kuraimibank.com.	329	IN	TXT	"v=spf1 include:spf.protection.outlook.com -all"

;; AUTHORITY SECTION:
kuraimibank.com.	2636	IN	NS	ns77.domaincontrol.com.
kuraimibank.com.	2636	IN	NS	ns78.domaincontrol.com.

;; ADDITIONAL SECTION:
kuraimibank.com.	369	IN	A	78.141.224.28


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] Detect SSL Certificate Issuer


- **ID:** 8f521d8ab974

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.kuraimibank.com:443

- **Description:** Extract the issuer's organization from the target's certificate. Issuers are entities which sign and distribute certificates.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Detect SSL Certificate Issuer


- **ID:** d3c8c9bb3b47

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** kuraimibank.com:443

- **Description:** Extract the issuer's organization from the target's certificate. Issuers are entities which sign and distribute certificates.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Email Service Detector


- **ID:** 3814fd425632

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 43837
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;www.kuraimibank.com.	IN	 MX


- **Description:** An email service was detected. Check the email service or spam filter that is used for a domain.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 43837
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 2, ADDITIONAL: 1

;; QUESTION SECTION:
;www.kuraimibank.com.	IN	 MX

;; ANSWER SECTION:
www.kuraimibank.com.	2821	IN	CNAME	kuraimibank.com.
kuraimibank.com.	328	IN	MX	0 kuraimibank-com.mail.protection.outlook.com.

;; AUTHORITY SECTION:
kuraimibank.com.	2636	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	2636	IN	NS	ns77.domaincontrol.com.

;; ADDITIONAL SECTION:
kuraimibank.com.	369	IN	A	78.141.224.28


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] Email Service Detector


- **ID:** 3fe129112ff1

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 37999
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;ftp.kuraimibank.com.	IN	 MX


- **Description:** An email service was detected. Check the email service or spam filter that is used for a domain.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 37999
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 2, ADDITIONAL: 1

;; QUESTION SECTION:
;ftp.kuraimibank.com.	IN	 MX

;; ANSWER SECTION:
ftp.kuraimibank.com.	200	IN	CNAME	kuraimibank.com.
kuraimibank.com.	2858	IN	MX	0 kuraimibank-com.mail.protection.outlook.com.

;; AUTHORITY SECTION:
kuraimibank.com.	1465	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	1465	IN	NS	ns77.domaincontrol.com.

;; ADDITIONAL SECTION:
kuraimibank.com.	500	IN	A	78.141.224.28


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] Email Service Detector


- **ID:** 97e0306eea49

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 17104
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;kuraimibank.com.	IN	 MX


- **Description:** An email service was detected. Check the email service or spam filter that is used for a domain.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 17104
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;kuraimibank.com.	IN	 MX

;; ANSWER SECTION:
kuraimibank.com.	3600	IN	MX	0 kuraimibank-com.mail.protection.outlook.com.

;; AUTHORITY SECTION:
kuraimibank.com.	2207	IN	NS	ns77.domaincontrol.com.
kuraimibank.com.	2207	IN	NS	ns78.domaincontrol.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] HTTP Missing Security Headers


- **ID:** 0d99f696a71f

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: smtp.kuraimibank.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10; rv:33.0) Gecko/20100101 Firefox/33.0
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:11:28 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-085777"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 17f14b2fddc7

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: imap.kuraimibank.com
User-Agent: Mozilla/5.0 (CentOS; Linux i686) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:01:04 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-070267"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 18d9e3f56730

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: imap.kuraimibank.com
User-Agent: Mozilla/5.0 (CentOS; Linux i686) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:01:04 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-070267"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 3244a23cb80b

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: smtp.kuraimibank.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10; rv:33.0) Gecko/20100101 Firefox/33.0
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:11:28 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-085777"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 36c74150bbd6

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: smtp.kuraimibank.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10; rv:33.0) Gecko/20100101 Firefox/33.0
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:11:28 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-085777"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 39ae5dda0c15

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: imap.kuraimibank.com
User-Agent: Mozilla/5.0 (CentOS; Linux i686) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:01:04 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-070267"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 4d1ba08d4380

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: imap.kuraimibank.com
User-Agent: Mozilla/5.0 (CentOS; Linux i686) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:01:04 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-070267"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 4f7b4621b3fe

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: imap.kuraimibank.com
User-Agent: Mozilla/5.0 (CentOS; Linux i686) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:01:04 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-070267"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 5636ec2288b6

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: imap.kuraimibank.com
User-Agent: Mozilla/5.0 (CentOS; Linux i686) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:01:04 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-070267"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 5d20d948fd22

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: imap.kuraimibank.com
User-Agent: Mozilla/5.0 (CentOS; Linux i686) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:01:04 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-070267"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 615d123fd8d6

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: smtp.kuraimibank.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10; rv:33.0) Gecko/20100101 Firefox/33.0
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:11:28 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-085777"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 6ee901ae7fa1

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: smtp.kuraimibank.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10; rv:33.0) Gecko/20100101 Firefox/33.0
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:11:28 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-085777"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 738ed5a59130

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: imap.kuraimibank.com
User-Agent: Mozilla/5.0 (CentOS; Linux i686) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:01:04 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-070267"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 873964063d60

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: smtp.kuraimibank.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10; rv:33.0) Gecko/20100101 Firefox/33.0
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:11:28 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-085777"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 9c51537a6b6f

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: smtp.kuraimibank.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10; rv:33.0) Gecko/20100101 Firefox/33.0
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:11:28 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-085777"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** aa85b3f2ce09

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: smtp.kuraimibank.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10; rv:33.0) Gecko/20100101 Firefox/33.0
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:11:28 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-085777"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** ba0025d8a5b2

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: smtp.kuraimibank.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10; rv:33.0) Gecko/20100101 Firefox/33.0
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:11:28 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-085777"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** cb1d487434f8

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: smtp.kuraimibank.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10; rv:33.0) Gecko/20100101 Firefox/33.0
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:11:28 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-085777"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** d79f5451e908

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: imap.kuraimibank.com
User-Agent: Mozilla/5.0 (CentOS; Linux i686) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:01:04 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-070267"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** e5063d202230

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: imap.kuraimibank.com
User-Agent: Mozilla/5.0 (CentOS; Linux i686) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:01:04 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-070267"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] Host in scope via cert SAN: kuraimibank.com


- **ID:** a789c669f5c1

- **Severity:** informational

- **Confidence:** 0.60

- **Status:** candidate

- **Source:** httpx

- **Location:** kuraimibank.com

- **Description:** Discovered host kuraimibank.com via the TLS certificate's SAN list; it is in scope (matches domain 'kuraimibank.com') and is a candidate for probing.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



### [informational] Live host: http://ftp.kuraimibank.com


- **ID:** a7d98f143db1

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** httpx

- **Location:** http://ftp.kuraimibank.com

- **Description:** httpx probe: server: BaseHTTP/0.6 Python/3.14.7; tech: Python:3.14.7; status: 502

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



### [informational] Live host: http://imap.kuraimibank.com


- **ID:** 5de5796922e2

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** httpx

- **Location:** http://imap.kuraimibank.com

- **Description:** httpx probe: server: BaseHTTP/0.6 Python/3.14.7; tech: Python:3.14.7; status: 429

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



### [informational] Live host: http://smtp.kuraimibank.com


- **ID:** 46ac025a9d03

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** httpx

- **Location:** http://smtp.kuraimibank.com

- **Description:** httpx probe: server: BaseHTTP/0.6 Python/3.14.7; tech: Python:3.14.7; status: 429

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



### [informational] Live host: http://test.kuraimibank.com


- **ID:** a182443079ac

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** httpx

- **Location:** http://test.kuraimibank.com

- **Description:** httpx probe: server: BaseHTTP/0.6 Python/3.14.7; tech: Python:3.14.7; status: 502

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



### [informational] MX Record Detection


- **ID:** 00704a86e8c9

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 43837
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;www.kuraimibank.com.	IN	 MX


- **Description:** An MX record was detected. MX records direct emails to a mail exchange server.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 43837
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 2, ADDITIONAL: 1

;; QUESTION SECTION:
;www.kuraimibank.com.	IN	 MX

;; ANSWER SECTION:
www.kuraimibank.com.	2821	IN	CNAME	kuraimibank.com.
kuraimibank.com.	328	IN	MX	0 kuraimibank-com.mail.protection.outlook.com.

;; AUTHORITY SECTION:
kuraimibank.com.	2636	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	2636	IN	NS	ns77.domaincontrol.com.

;; ADDITIONAL SECTION:
kuraimibank.com.	369	IN	A	78.141.224.28


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] MX Record Detection


- **ID:** 8f98e5199a77

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 37999
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;ftp.kuraimibank.com.	IN	 MX


- **Description:** An MX record was detected. MX records direct emails to a mail exchange server.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 37999
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 2, ADDITIONAL: 1

;; QUESTION SECTION:
;ftp.kuraimibank.com.	IN	 MX

;; ANSWER SECTION:
ftp.kuraimibank.com.	200	IN	CNAME	kuraimibank.com.
kuraimibank.com.	2858	IN	MX	0 kuraimibank-com.mail.protection.outlook.com.

;; AUTHORITY SECTION:
kuraimibank.com.	1465	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	1465	IN	NS	ns77.domaincontrol.com.

;; ADDITIONAL SECTION:
kuraimibank.com.	500	IN	A	78.141.224.28


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] MX Record Detection


- **ID:** c7488974fae7

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 17104
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;kuraimibank.com.	IN	 MX


- **Description:** An MX record was detected. MX records direct emails to a mail exchange server.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 17104
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;kuraimibank.com.	IN	 MX

;; ANSWER SECTION:
kuraimibank.com.	3600	IN	MX	0 kuraimibank-com.mail.protection.outlook.com.

;; AUTHORITY SECTION:
kuraimibank.com.	2207	IN	NS	ns77.domaincontrol.com.
kuraimibank.com.	2207	IN	NS	ns78.domaincontrol.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] NS Record Detection


- **ID:** 3c6cda10ca78

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 58946
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;kuraimibank.com.	IN	 NS


- **Description:** An NS record was detected. An NS record delegates a subdomain to a set of name servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 58946
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;kuraimibank.com.	IN	 NS

;; ANSWER SECTION:
kuraimibank.com.	2206	IN	NS	ns77.domaincontrol.com.
kuraimibank.com.	2206	IN	NS	ns78.domaincontrol.com.

;; AUTHORITY SECTION:
kuraimibank.com.	2206	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	2206	IN	NS	ns77.domaincontrol.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] NS Record Detection


- **ID:** 79f24b9cda7a

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 14706
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;www.kuraimibank.com.	IN	 NS


- **Description:** An NS record was detected. An NS record delegates a subdomain to a set of name servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 14706
;; flags: qr rd ra; QUERY: 1, ANSWER: 3, AUTHORITY: 2, ADDITIONAL: 1

;; QUESTION SECTION:
;www.kuraimibank.com.	IN	 NS

;; ANSWER SECTION:
www.kuraimibank.com.	2821	IN	CNAME	kuraimibank.com.
kuraimibank.com.	2636	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	2636	IN	NS	ns77.domaincontrol.com.

;; AUTHORITY SECTION:
kuraimibank.com.	2636	IN	NS	ns77.domaincontrol.com.
kuraimibank.com.	2636	IN	NS	ns78.domaincontrol.com.

;; ADDITIONAL SECTION:
kuraimibank.com.	369	IN	A	78.141.224.28


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] NS Record Detection


- **ID:** cbbf35a720a7

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 54560
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;smtp.kuraimibank.com.	IN	 NS


- **Description:** An NS record was detected. An NS record delegates a subdomain to a set of name servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 54560
;; flags: qr rd ra; QUERY: 1, ANSWER: 3, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;smtp.kuraimibank.com.	IN	 NS

;; ANSWER SECTION:
smtp.kuraimibank.com.	1441	IN	CNAME	smtp.secureserver.net.
smtp.secureserver.net.	85828	IN	NS	cns3.secureserver.net.
smtp.secureserver.net.	85828	IN	NS	cns4.secureserver.net.

;; AUTHORITY SECTION:
smtp.secureserver.net.	85828	IN	NS	cns4.secureserver.net.
smtp.secureserver.net.	85828	IN	NS	cns3.secureserver.net.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] NS Record Detection


- **ID:** fe591f39981b

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 9400
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;ftp.kuraimibank.com.	IN	 NS


- **Description:** An NS record was detected. An NS record delegates a subdomain to a set of name servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 9400
;; flags: qr rd ra; QUERY: 1, ANSWER: 3, AUTHORITY: 2, ADDITIONAL: 1

;; QUESTION SECTION:
;ftp.kuraimibank.com.	IN	 NS

;; ANSWER SECTION:
ftp.kuraimibank.com.	200	IN	CNAME	kuraimibank.com.
kuraimibank.com.	1465	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	1465	IN	NS	ns77.domaincontrol.com.

;; AUTHORITY SECTION:
kuraimibank.com.	1465	IN	NS	ns77.domaincontrol.com.
kuraimibank.com.	1465	IN	NS	ns78.domaincontrol.com.

;; ADDITIONAL SECTION:
kuraimibank.com.	500	IN	A	78.141.224.28


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] Nginx End-of-Life - Detect


- **ID:** 55a5b4b99d67

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: www.kuraimibank.com
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** Detected Nginx versions that have reached End-of-Life (EOL) and no longer receive security updates.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 301 Moved Permanently
Content-Length: 169
Connection: keep-alive
Content-Type: text/html
Date: Sun, 20 Dec 2026 16:31:48 GMT
Location: https://kuraimibank.com/
Server: nginx/1.26.2

<html>
<head><title>301 Moved Permanently</title></head>
<body>
<center><h1>301 Moved Permanently</h1></center>
<hr><center>nginx/1.26.2</center>
</body>
</html>


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] No DMARC record observed — ftp.kuraimibank.com


- **ID:** 5680d4b82a10

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** email-dns

- **Location:** ftp.kuraimibank.com

- **Description:** ftp.kuraimibank.com publishes SPF but no DMARC record was observed in this scan. Verify directly: without an enforced DMARC policy the domain is easier to spoof.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Publish/raise a DMARC policy to p=quarantine or p=reject (after monitoring) so unauthenticated mail claiming this domain is rejected, not just observed.



### [informational] No DMARC record observed — www.kuraimibank.com


- **ID:** 05e79b053f07

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** email-dns

- **Location:** www.kuraimibank.com

- **Description:** www.kuraimibank.com publishes SPF but no DMARC record was observed in this scan. Verify directly: without an enforced DMARC policy the domain is easier to spoof.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Publish/raise a DMARC policy to p=quarantine or p=reject (after monitoring) so unauthenticated mail claiming this domain is rejected, not just observed.



### [informational] Open port 443/tcp on kuraimibank.com


- **ID:** 34280e72f41a

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** kuraimibank.com:443/tcp

- **Description:** connect scan: 443/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 53/tcp on imap.kuraimibank.com


- **ID:** 57832883ecfe

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** imap.kuraimibank.com:53/tcp

- **Description:** connect scan: 53/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 53/tcp on kuraimibank.com


- **ID:** f5e38b261c7d

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** kuraimibank.com:53/tcp

- **Description:** connect scan: 53/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 53/tcp on smtp.kuraimibank.com


- **ID:** d8f3c0692936

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** smtp.kuraimibank.com:53/tcp

- **Description:** connect scan: 53/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 993/tcp on imap.kuraimibank.com


- **ID:** f070a3a2ddac

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** imap.kuraimibank.com:993/tcp

- **Description:** connect scan: 993/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 995/tcp on imap.kuraimibank.com


- **ID:** 4582e10edc54

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** imap.kuraimibank.com:995/tcp

- **Description:** connect scan: 995/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Redirecting to https://kuraimibank.com/ar


- **ID:** 6c0a6fd238c0

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** httpx

- **Location:** https://kuraimibank.com

- **Description:** httpx probe: server: nginx; tech: HSTS, Laravel, Nginx, PHP; status: 302

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



### [informational] SPF Record - Detection


- **ID:** 5f0fe7fdefb2

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 30996
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;www.kuraimibank.com.	IN	 TXT


- **Description:** An SPF TXT record was detected

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 30996
;; flags: qr rd ra; QUERY: 1, ANSWER: 5, AUTHORITY: 2, ADDITIONAL: 1

;; QUESTION SECTION:
;www.kuraimibank.com.	IN	 TXT

;; ANSWER SECTION:
www.kuraimibank.com.	2821	IN	CNAME	kuraimibank.com.
kuraimibank.com.	329	IN	TXT	"google-site-verification=DF7ugtJIzrFRUP3BKGe5CVR4wPVvoidpwy5qDhR3pag"
kuraimibank.com.	329	IN	TXT	"test123123"
kuraimibank.com.	329	IN	TXT	"cisco-ci-domain-verification=e9c95c1ebc97ad8c2c737f568acbd4f3722e6abf92d38252af6283f4e17cca5"
kuraimibank.com.	329	IN	TXT	"v=spf1 include:spf.protection.outlook.com -all"

;; AUTHORITY SECTION:
kuraimibank.com.	2636	IN	NS	ns77.domaincontrol.com.
kuraimibank.com.	2636	IN	NS	ns78.domaincontrol.com.

;; ADDITIONAL SECTION:
kuraimibank.com.	369	IN	A	78.141.224.28


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] SPF Record - Detection


- **ID:** dfe745ac9fd6

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 21296
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;ftp.kuraimibank.com.	IN	 TXT


- **Description:** An SPF TXT record was detected

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 21296
;; flags: qr rd ra; QUERY: 1, ANSWER: 5, AUTHORITY: 2, ADDITIONAL: 1

;; QUESTION SECTION:
;ftp.kuraimibank.com.	IN	 TXT

;; ANSWER SECTION:
ftp.kuraimibank.com.	200	IN	CNAME	kuraimibank.com.
kuraimibank.com.	2859	IN	TXT	"v=spf1 include:spf.protection.outlook.com -all"
kuraimibank.com.	2859	IN	TXT	"google-site-verification=DF7ugtJIzrFRUP3BKGe5CVR4wPVvoidpwy5qDhR3pag"
kuraimibank.com.	2859	IN	TXT	"test123123"
kuraimibank.com.	2859	IN	TXT	"cisco-ci-domain-verification=e9c95c1ebc97ad8c2c737f568acbd4f3722e6abf92d38252af6283f4e17cca5"

;; AUTHORITY SECTION:
kuraimibank.com.	1465	IN	NS	ns78.domaincontrol.com.
kuraimibank.com.	1465	IN	NS	ns77.domaincontrol.com.

;; ADDITIONAL SECTION:
kuraimibank.com.	500	IN	A	78.141.224.28


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] SPF Record - Detection


- **ID:** ef76f95a4a1e

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 8643
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;kuraimibank.com.	IN	 TXT


- **Description:** An SPF TXT record was detected

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 8643
;; flags: qr rd ra; QUERY: 1, ANSWER: 4, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;kuraimibank.com.	IN	 TXT

;; ANSWER SECTION:
kuraimibank.com.	3600	IN	TXT	"cisco-ci-domain-verification=e9c95c1ebc97ad8c2c737f568acbd4f3722e6abf92d38252af6283f4e17cca5"
kuraimibank.com.	3600	IN	TXT	"v=spf1 include:spf.protection.outlook.com -all"
kuraimibank.com.	3600	IN	TXT	"google-site-verification=DF7ugtJIzrFRUP3BKGe5CVR4wPVvoidpwy5qDhR3pag"
kuraimibank.com.	3600	IN	TXT	"test123123"

;; AUTHORITY SECTION:
kuraimibank.com.	2206	IN	NS	ns77.domaincontrol.com.
kuraimibank.com.	2206	IN	NS	ns78.domaincontrol.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] SRV Record Service - Detect


- **ID:** dd899a5a7c61

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 584
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;_sips._tcp.kuraimibank.com.	IN	 SRV


- **Description:** Detected services via SRV (Service) DNS records. SRV records defined the location of servers for specified services.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 584
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;_sips._tcp.kuraimibank.com.	IN	 SRV

;; ANSWER SECTION:
_sips._tcp.kuraimibank.com.	604800	IN	SRV	10 10 5061 vcse1.kuraimibank.com.

;; AUTHORITY SECTION:
kuraimibank.com.	2207	IN	NS	ns77.domaincontrol.com.
kuraimibank.com.	2207	IN	NS	ns78.domaincontrol.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] SSL DNS Names


- **ID:** 280161812be0

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.kuraimibank.com:443

- **Description:** Extract the Subject Alternative Name (SAN) from the target's certificate. SAN facilitates the usage of additional hostnames with the same certificate.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] SSL DNS Names


- **ID:** 9a2c30011a5c

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** kuraimibank.com:443

- **Description:** Extract the Subject Alternative Name (SAN) from the target's certificate. SAN facilitates the usage of additional hostnames with the same certificate.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Subdomain in scope: ftp.kuraimibank.com


- **ID:** a88fb16190ab

- **Severity:** informational

- **Confidence:** 0.60

- **Status:** candidate

- **Source:** subdomains

- **Location:** ftp.kuraimibank.com

- **Description:** Resolved in-scope subdomain ftp.kuraimibank.com (78.141.224.28) discovered via dns-brute; added to the probe set.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Subdomain in scope: imap.kuraimibank.com


- **ID:** 7fe94c46ef98

- **Severity:** informational

- **Confidence:** 0.60

- **Status:** candidate

- **Source:** subdomains

- **Location:** imap.kuraimibank.com

- **Description:** Resolved in-scope subdomain imap.kuraimibank.com (92.204.80.24) discovered via dns-brute; added to the probe set.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Subdomain in scope: smtp.kuraimibank.com


- **ID:** 1914cd50cec8

- **Severity:** informational

- **Confidence:** 0.60

- **Status:** candidate

- **Source:** subdomains

- **Location:** smtp.kuraimibank.com

- **Description:** Resolved in-scope subdomain smtp.kuraimibank.com (92.204.80.20) discovered via dns-brute; added to the probe set.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Subdomain in scope: test.kuraimibank.com


- **ID:** 7615d20df54a

- **Severity:** informational

- **Confidence:** 0.60

- **Status:** candidate

- **Source:** subdomains

- **Location:** test.kuraimibank.com

- **Description:** Resolved in-scope subdomain test.kuraimibank.com (78.141.224.28) discovered via dns-brute; added to the probe set.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Subdomain in scope: www.kuraimibank.com


- **ID:** 85847ee1e126

- **Severity:** informational

- **Confidence:** 0.60

- **Status:** candidate

- **Source:** subdomains

- **Location:** www.kuraimibank.com

- **Description:** Resolved in-scope subdomain www.kuraimibank.com (78.141.224.28) discovered via dns-brute; added to the probe set.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] TLS Version - Detect


- **ID:** 5d798415bd13

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** kuraimibank.com:443

- **Description:** TLS version detection is a security process used to determine the version of the Transport Layer Security (TLS) protocol used by a computer or server.
It is important to detect the TLS version in order to ensure secure communication between two computers or servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] TLS Version - Detect


- **ID:** 6e51730f0e4e

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.kuraimibank.com:443

- **Description:** TLS version detection is a security process used to determine the version of the Transport Layer Security (TLS) protocol used by a computer or server.
It is important to detect the TLS version in order to ensure secure communication between two computers or servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] TLS Version - Detect


- **ID:** 7b59daf159cc

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** kuraimibank.com:443

- **Description:** TLS version detection is a security process used to determine the version of the Transport Layer Security (TLS) protocol used by a computer or server.
It is important to detect the TLS version in order to ensure secure communication between two computers or servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] TLS Version - Detect


- **ID:** c81cb515cb8b

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.kuraimibank.com:443

- **Description:** TLS version detection is a security process used to determine the version of the Transport Layer Security (TLS) protocol used by a computer or server.
It is important to detect the TLS version in order to ensure secure communication between two computers or servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Targeted validation summary


- **ID:** 8cd3b3dbea7c

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** targeted-validation

- **Location:** https://www.kuraimibank.com

- **Description:** drag0n ran each known-vulnerable version's own nuclei template against the host that disclosed it, through the scope-enforcing proxy, to see which version-based candidates are actually present/exploitable here. Outcome: 15 candidate(s) attempted; 15 had no nuclei template available to test (coverage limit, left candidate — not a failure). A candidate that was not confirmed is NOT cleared — it stays a candidate; validation simply did not (or could not) confirm it.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review which version-based candidates targeted validation confirmed, left as candidates, or could not test; an unconfirmed candidate is not cleared.



### [informational] Wappalyzer Technology Detection


- **ID:** 6e59d0f60fdd

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: www.kuraimibank.com
User-Agent: Mozilla/5.0 (Macintosh; U; PPC Mac OS X 10_10_3 rv:2.0; so-DJ) AppleWebKit/533.15.6 (KHTML, like Gecko) Version/4.0.2 Safari/533.15.6
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** Wappalyzer Technology Detection

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 301 Moved Permanently
Content-Length: 169
Connection: keep-alive
Content-Type: text/html
Date: Sun, 20 Dec 2026 16:31:47 GMT
Location: https://kuraimibank.com/
Server: nginx/1.26.2

<html>
<head><title>301 Moved Permanently</title></head>
<body>
<center><h1>301 Moved Permanently</h1></center>
<hr><center>nginx/1.26.2</center>
</body>
</html>


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Wappalyzer Technology Detection


- **ID:** 8627dca9a9ee

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: imap.kuraimibank.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** Wappalyzer Technology Detection

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:01:13 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-070607"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Wappalyzer Technology Detection


- **ID:** e34c340b0ef8

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: smtp.kuraimibank.com
User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:1.9.6.20) Gecko/ Firefox/3.6.1
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** Wappalyzer Technology Detection

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 16:12:03 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-087174"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] ftp.kuraimibank.com shares IP 78.141.224.28 with kuraimibank.com (same open ports)


- **ID:** f06449c590a8

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** ftp.kuraimibank.com

- **Description:** ftp.kuraimibank.com resolves to 78.141.224.28, already port-scanned as kuraimibank.com; open ports: [53, 443]

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] test.kuraimibank.com shares IP 78.141.224.28 with kuraimibank.com (same open ports)


- **ID:** a978162415c2

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** test.kuraimibank.com

- **Description:** test.kuraimibank.com resolves to 78.141.224.28, already port-scanned as kuraimibank.com; open ports: [53, 443]

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] www.kuraimibank.com shares IP 78.141.224.28 with kuraimibank.com (same open ports)


- **ID:** 40bcd202e97f

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** www.kuraimibank.com

- **Description:** www.kuraimibank.com resolves to 78.141.224.28, already port-scanned as kuraimibank.com; open ports: [53, 443]

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



## Artifacts & Sensitivity Notice


Full PoC scripts, raw exploit request/response bodies, and raw tool output are stored under ``drag0n_run_artifacts/<run_id>/`` and are **NOT included inline** in this report — they can be sensitive. The exploit audit log is append-only, mode ``0600``, and git-ignored.


Artifacts directory: ``runs/0dcec37e9e0e``


_Generated by drag0n 0.0.1_
