# drag0n Scan Report


- **Engagement:** YCTP assessment

- **Target(s):** aljhospital.com, yctp.net, alraziuni.edu.ye, ust.edu.ye, localhost

- **Repo paths:** /home/MAKEITREAL/targets/YCTP, /home/MAKEITREAL/targets/juice-shop

- **Images:** node:*, yctp/*:*

- **Run ID:** hos

- **Timestamp:** 2026-12-20T17:45:10+00:00

- **Scan modes/tools:** drag0n_engine.operator, email-dns, httpx, nuclei, origin-exposure, portscan, subdomains


---


## Executive Summary


- **Total findings:** 69


| Severity | Count |

|----------|-------|

| Critical | 1 |

| High | 0 |

| Medium | 1 |

| Low | 5 |

| Informational | 62 |

| **Total** | **69** |



> Severities are each scanning tool's own rating, not a drag0n judgement. Configuration/hardening findings carry the scanner's hardening rating — a best-practice recommendation, not a confirmed exploitable vulnerability. Only findings with status "validated" have a reproducible, drag0n-confirmed proof.


- **LLM-verified findings:** 0


---


## Fix first — prioritized remediation


> Ordered by what to do first: drag0n-confirmed (validated) issues, then actively-exploited (CISA KEV), then severity and exploitation probability. Each item is one fix; a version upgrade clears all of that version's CVEs at once. This ranks the fixes; it does not re-rate severity.


1. **[critical]** Apply the vendor patch or fix referenced in the nuclei template; if no patch exists yet, restrict network access to the affected endpoint. (affects: vpn.aljhospital.com)

2. **[medium]** Firewall the origin server to accept connections only from the CDN's published IP ranges; remove origin IPs from public DNS/SPF/MX records and from non-proxied subdomains so the CDN/WAF cannot be bypassed. (affects: aljhospital.com)

3. **[low]** Review the nuclei finding and apply hardening where practical; monitor for a vendor patch. — clears 4 (affects: aljhospital.com, www.aljhospital.com)

4. **[low]** Publish/raise a DMARC policy to p=quarantine or p=reject (after monitoring) so unauthenticated mail claiming this domain is rejected, not just observed. (affects: aljhospital.com)


---


## Scope & Methodology


- **Target(s):** aljhospital.com, yctp.net, alraziuni.edu.ye, ust.edu.ye, localhost

- **Repo paths:** /home/MAKEITREAL/targets/YCTP, /home/MAKEITREAL/targets/juice-shop

- **Images:** node:*, yctp/*:*



This assessment was produced by drag0n's deterministic pipeline: reconnaissance and asset discovery, finding ranking, targeted hunting, and — where authorized — scope-gated exploit confirmation. All target traffic is routed through a scope-enforcing proxy; a finding is marked validated only when a real, reproducible proof was obtained. Tools used in this run: drag0n_engine.operator, email-dns, httpx, nuclei, origin-exposure, portscan, subdomains.


Per-finding confidence reflects the detecting tool's own rating or reliability for that check, not a drag0n per-finding computation.


**Subdomain discovery.** The probe set was expanded with subdomains discovered passively (DNS resolution of common names and, when online, certificate-transparency records). Only hosts that resolved **and** fell within the authorized scope were probed; no speculative or out-of-scope host was contacted.


**Scan coverage:** Scanners that ran: subdomains, cert-san, portscan, httpx, banner, nuclei. All planned scanners ran, but coverage was reduced on some hosts (see below).


> ⚠ **Access interference — the following host(s) blocked or rate-limited the scanner during this run, so their coverage is INCOMPLETE:**
>

> - `aljhospital.com` — Cloudflare challenge/block page (HTTP 403)

> - `vpn.aljhospital.com` — rate-limited (HTTP 429 Too Many Requests)

> - `www.aljhospital.com` — Cloudflare challenge/block page (HTTP 403)

>
> The target's firewall or rate-limiter returned block/challenge responses instead of normal content, so version headers and services for these hosts may be hidden — a service whose version correlated to CVEs in an unblocked scan can simply vanish here. This is itself a result — a control is active — not evidence the host is clean. Re-test after coordinating an allowlist for the testing source, or by throttling and spacing out requests; drag0n can label its probes with an identifying User-Agent or header (--scan-ua / --scan-header) for an authorized client to allowlist — it identifies the scan, it does not bypass the control. Do not read the reduced findings as a safer target.


---


## Findings


Sorted critical → informational. PoC/request bodies are sensitive and are NOT included inline; full PoC scripts and raw tool output live in ``drag0n_run_artifacts/<run_id>/`` (see footer).


### Overview by rule


| Rule | Severity | Count |

|------|----------|-------|

| Chamilo 1.11.14 - SQL Injection | Critical | 1 |

| Exposed origin behind CDN — 1 candidate IP(s) | Medium | 1 |

| DMARC present but not enforced (p=none) — aljhospital.com | Low | 1 |

| Weak Cipher Suites Detection | Low | 1 |

| Weak Cipher Suites Detection | Low | 1 |

| Weak Cipher Suites Detection | Low | 1 |

| Weak Cipher Suites Detection | Low | 1 |

| AAAA Record - IPv6 Detection | Informational | 1 |

| AAAA Record - IPv6 Detection | Informational | 1 |

| Add DOM EventListener - Detection | Informational | 1 |

| Add DOM EventListener - Detection | Informational | 1 |

| Attention Required! \| Cloudflare | Informational | 1 |

| Attention Required! \| Cloudflare | Informational | 1 |

| CDN-fronted hosts (Cloudflare): 2 | Informational | 1 |

| DKIM Record - Detection | Informational | 1 |

| DNS DMARC - Detect | Informational | 1 |

| DNS TXT Record Detected | Informational | 1 |

| DNS WAF Detection | Informational | 1 |

| Deprecated SSL/TLS Protocols - Detect | Informational | 1 |

| Deprecated SSL/TLS Protocols - Detect | Informational | 1 |

| Deprecated SSL/TLS Protocols - Detect | Informational | 1 |

| Deprecated SSL/TLS Protocols - Detect | Informational | 1 |

| Detect SSL Certificate Issuer | Informational | 1 |

| Detect SSL Certificate Issuer | Informational | 1 |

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

| Host in scope via cert SAN: aljhospital.com | Informational | 1 |

| Live host: http://vpn.aljhospital.com | Informational | 1 |

| MX Record Detection | Informational | 1 |

| NS Record Detection | Informational | 1 |

| Open port 443/tcp on aljhospital.com | Informational | 1 |

| Open port 443/tcp on www.aljhospital.com | Informational | 1 |

| Open port 53/tcp on aljhospital.com | Informational | 1 |

| Open port 53/tcp on vpn.aljhospital.com | Informational | 1 |

| Open port 53/tcp on www.aljhospital.com | Informational | 1 |

| Open port 80/tcp on aljhospital.com | Informational | 1 |

| Open port 80/tcp on www.aljhospital.com | Informational | 1 |

| Open port 8080/tcp on aljhospital.com | Informational | 1 |

| Open port 8080/tcp on www.aljhospital.com | Informational | 1 |

| Open port 8443/tcp on aljhospital.com | Informational | 1 |

| Open port 8443/tcp on www.aljhospital.com | Informational | 1 |

| SPF Record - Detection | Informational | 1 |

| SSL DNS Names | Informational | 1 |

| SSL DNS Names | Informational | 1 |

| Subdomain in scope: vpn.aljhospital.com | Informational | 1 |

| Subdomain in scope: www.aljhospital.com | Informational | 1 |

| TLS Version - Detect | Informational | 1 |

| TLS Version - Detect | Informational | 1 |

| TLS Version - Detect | Informational | 1 |

| TLS Version - Detect | Informational | 1 |

| TLS Version - Detect | Informational | 1 |

| TLS Version - Detect | Informational | 1 |

| TLS Version - Detect | Informational | 1 |

| TLS Version - Detect | Informational | 1 |

| Wappalyzer Technology Detection | Informational | 1 |

| Wappalyzer Technology Detection | Informational | 1 |

| Wildcard TLS Certificate | Informational | 1 |

| Wildcard TLS Certificate | Informational | 1 |

| Wildcard cert SAN observed: *.aljhospital.com | Informational | 1 |

| Wildcard cert SAN observed: *.aljhospital.com | Informational | 1 |



### [critical] Chamilo 1.11.14 - SQL Injection


- **ID:** 234bda785689

- **Severity:** critical

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** POST /main/inc/ajax/extra_field.ajax.php?a=search_options_from_tags HTTP/1.1
Host: vpn.aljhospital.com
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:64.0) Gecko/20100101 Firefox/64.0
Content-Length: 89
Content-Type: application/x-www-form-urlencoded
Accept-Encoding: gzip

type=image&field_id=image&tag=image&from=image&search=image&options=["test') or 1=1 -- "]

- **Description:** Chamilo 1.1.14 contains a SQL injection vulnerability. An attacker can possibly obtain sensitive information from a database, modify data, and execute unauthorized administrative operations in the context of the affected site.

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Response:** HTTP/1.1 400 Bad request syntax ('type=image&field_id=image&tag=image&from=image&search=image&options=["test\'); INSERT INTO extra_field_rel_tag(field_id, tag_id, item_id) VALUES (16, 16, 16); INSERT INTO extra_field_values(field_id, item_id,value) VALUES (16, 16,\'3NkOAY3E83av6AmllaHiViKWRLN\'); INSERT INTO extra_field_options(option_value) VALUES (\'3NkOAY3E83av6AmllaHiViKWRLN\'); INSERT INTO tag (id, tag, field_id,count) VALUES(16, \'3NkOAY3E83av6AmllaHiViKWRLN\', 16,0) ON DUPLICATE KEY UPDATE     tag=\'3NkOAY3E83av6AmllaHiViKWRLN\', field_id=16, count=0;  -- "]POST http://vpn.aljhospital.com/main/inc/ajax/extra_field.ajax.php?a=search_options_from_tags HTTP/1.1')
Connection: close
Content-Length: 1139
Content-Type: text/html;charset=utf-8
Date: Sun, 20 Dec 2026 17:28:29 GMT
Server: BaseHTTP/0.6 Python/3.14.7

<!DOCTYPE HTML>
<html lang="en">
    <head>
        <meta charset="utf-8">
        <style type="text/css">
            :root {
                color-scheme: light dark;
            }
        </style>
        <title>Error response</title>
    </head>
    <body>
        <h1>Error response</h1>
        <p>Error code: 400</p>
        <p>Message: Bad request syntax ('type=image&amp;field_id=image&amp;tag=image&amp;from=image&amp;search=image&amp;options=["test\'); INSERT INTO extra_field_rel_tag(field_id, tag_id, item_id) VALUES (16, 16, 16); INSERT INTO extra_field_values(field_id, item_id,value) VALUES (16, 16,\'3NkOAY3E83av6AmllaHiViKWRLN\'); INSERT INTO extra_field_options(option_value) VALUES (\'3NkOAY3E83av6AmllaHiViKWRLN\'); INSERT INTO tag (id, tag, field_id,count) VALUES(16, \'3NkOAY3E83av6AmllaHiViKWRLN\', 16,0) ON DUPLICATE KEY UPDATE     tag=\'3NkOAY3E83av6AmllaHiViKWRLN\', field_id=16, count=0;  -- "]POST http://vpn.aljhospital.com/main/inc/ajax/extra_field.ajax.php?a=search_options_from_tags HTTP/1.1').</p>
        <p>Error code explanation: 400 - Bad request syntax or unsupported method.</p>
    </body>
</html>


- **Remediation:** Apply the vendor patch or fix referenced in the nuclei template; if no patch exists yet, restrict network access to the affected endpoint.

- **References:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html)



### [medium] Exposed origin behind CDN — 1 candidate IP(s)


- **ID:** a3ed4a4d372e

- **Severity:** medium

- **Confidence:** 0.60

- **Status:** candidate

- **Source:** origin-exposure

- **Location:** aljhospital.com

- **Description:** Host(s) served through Cloudflare: aljhospital.com, www.aljhospital.com. A candidate origin IP was found in the target's OWN public data: 37.224.117.211 (via direct A record of vpn.aljhospital.com). If this is the real origin and it accepts traffic directly, an attacker can bypass the Cloudflare WAF/rate-limiting by connecting to the IP. Confirm by scoping the IP and testing reachability; remediate by firewalling the origin to accept only Cloudflare ranges. Found passively — no CDN-bypass or internet-wide scanning was performed.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Firewall the origin server to accept connections only from the CDN's published IP ranges; remove origin IPs from public DNS/SPF/MX records and from non-proxied subdomains so the CDN/WAF cannot be bypassed.



### [low] DMARC present but not enforced (p=none) — aljhospital.com


- **ID:** 7e225a8cc1a8

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** email-dns

- **Location:** aljhospital.com

- **Description:** aljhospital.com publishes DMARC but with p=none — it only monitors; spoofed mail is still delivered: `v=DMARC1; p=none; rua=mailto:8419776f75764c318cbf677d6645fac1@dmarc-reports.cloudflare.net`.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Publish/raise a DMARC policy to p=quarantine or p=reject (after monitoring) so unauthenticated mail claiming this domain is rejected, not just observed.



### [low] Weak Cipher Suites Detection


- **ID:** 6c9dcc1ace38

- **Severity:** low

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** aljhospital.com:443

- **Description:** A weak cipher is defined as an encryption/decryption algorithm that uses a key of insufficient length. Using an insufficient length for a key in an encryption/decryption algorithm opens up the possibility (or probability) that the encryption scheme could be broken.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the nuclei finding and apply hardening where practical; monitor for a vendor patch.



### [low] Weak Cipher Suites Detection


- **ID:** 926182a23821

- **Severity:** low

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** aljhospital.com:443

- **Description:** A weak cipher is defined as an encryption/decryption algorithm that uses a key of insufficient length. Using an insufficient length for a key in an encryption/decryption algorithm opens up the possibility (or probability) that the encryption scheme could be broken.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the nuclei finding and apply hardening where practical; monitor for a vendor patch.



### [low] Weak Cipher Suites Detection


- **ID:** 69da172304e6

- **Severity:** low

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.aljhospital.com:443

- **Description:** A weak cipher is defined as an encryption/decryption algorithm that uses a key of insufficient length. Using an insufficient length for a key in an encryption/decryption algorithm opens up the possibility (or probability) that the encryption scheme could be broken.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the nuclei finding and apply hardening where practical; monitor for a vendor patch.



### [low] Weak Cipher Suites Detection


- **ID:** 0b14ffcf58ef

- **Severity:** low

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.aljhospital.com:443

- **Description:** A weak cipher is defined as an encryption/decryption algorithm that uses a key of insufficient length. Using an insufficient length for a key in an encryption/decryption algorithm opens up the possibility (or probability) that the encryption scheme could be broken.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the nuclei finding and apply hardening where practical; monitor for a vendor patch.



### [informational] AAAA Record - IPv6 Detection


- **ID:** 63f284274ecb

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 30316
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;aljhospital.com.	IN	 AAAA


- **Description:** An AAAA record was detected. AAAA records are used to map domain names to IPv6 addresses.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 30316
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;aljhospital.com.	IN	 AAAA

;; ANSWER SECTION:
aljhospital.com.	177	IN	AAAA	2a06:98c1:3121::c
aljhospital.com.	177	IN	AAAA	2a06:98c1:3120::c

;; AUTHORITY SECTION:
aljhospital.com.	85775	IN	NS	kehlani.ns.cloudflare.com.
aljhospital.com.	85775	IN	NS	arnold.ns.cloudflare.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] AAAA Record - IPv6 Detection


- **ID:** ddfa7b73efa6

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 45042
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;www.aljhospital.com.	IN	 AAAA


- **Description:** An AAAA record was detected. AAAA records are used to map domain names to IPv6 addresses.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 45042
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;www.aljhospital.com.	IN	 AAAA

;; ANSWER SECTION:
www.aljhospital.com.	300	IN	AAAA	2606:4700:3030::ac43:9535
www.aljhospital.com.	300	IN	AAAA	2606:4700:3035::6815:2fa4

;; AUTHORITY SECTION:
aljhospital.com.	84550	IN	NS	kehlani.ns.cloudflare.com.
aljhospital.com.	84550	IN	NS	arnold.ns.cloudflare.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] Add DOM EventListener - Detection


- **ID:** 81a682cf4ff8

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: aljhospital.com
User-Agent: Mozilla/5.0 (Kubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** Identifies the use of JavaScript addEventListener calls in the DOM.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 403 Forbidden
Transfer-Encoding: chunked
Alt-Svc: h3=":443"; ma=86400
Cache-Control: private, max-age=0, no-store, no-cache, must-revalidate, post-check=0, pre-check=0
Cf-Ray: a6d054bbff42f9ec-MCT
Connection: keep-alive
Content-Type: text/html; charset=UTF-8
Date: Sun, 20 Dec 2026 17:22:45 GMT
Expires: Thu, 01 Jan 1970 00:00:01 GMT
Nel: {"report_to":"cf-nel","success_fraction":0.0,"max_age":604800}
Referrer-Policy: same-origin
Report-To: {"group":"cf-nel","max_age":604800,"endpoints":[{"url":"https://a.nel.cloudflare.com/report/v4?s=mHU%2FuyEnQRsQGAtZgwYPmp7svn2TxfDPddv3sqIiqmc%2Bc%2FCxhL%2F95xXD%2BFMNNnRd1SRgiEj72n1GPcP0qw3GaGE%2BCmkCMsGyMn8yHi72r79KhomvaSEaBWXfmyBp4Zqo9Cg%3D"}]}
Server: cloudflare
Speculation-Rules: "/cdn-cgi/speculation"
X-Frame-Options: SAMEORIGIN

<!DOCTYPE html>
<!--[if lt IE 7]> <html class="no-js ie6 oldie" lang="en-US"> <![endif]-->
<!--[if IE 7]>    <html class="no-js ie7 oldie" lang="en-US"> <![endif]-->
<!--[if IE 8]>    <html class="no-js ie8 oldie" lang="en-US"> <![endif]-->
<!--[if gt IE 8]><!--> <html class="no-js" lang="en-US"> <!--<![endif]-->
<head>
<title>Attention Required! | Cloudflare</title>
<meta charset="UTF-8" />
<meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
<meta http-equiv="X-UA-Compatible" content="IE=Edge" />
<meta name="robots" content="noindex, nofollow" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<link rel="stylesheet" id="cf_styles-css" href="/cdn-cgi/styles/cf.errors.css" />
<!--[if lt IE 9]><link rel="stylesheet" id='cf_styles-ie-css' href="/cdn-cgi/styles/cf.errors.ie.css" /><![endif]-->
<style>body{margin:0;padding:0}</style>


<!--[if gte IE 10]><!-->
<script>
  if (!navigator.cookieEnabled) {
    window.addEventListener('DOMContentLoaded', function () {
      var cookieEl = document.getElementById('cookie-alert');
      cookieEl.style.display = 'block';
    })
  }
</script>
<!--<![endif]-->

</head>
<body>
  <div id="cf-wrapper">
  

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Add DOM EventListener - Detection


- **ID:** 7de46e7c0f62

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: www.aljhospital.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** Identifies the use of JavaScript addEventListener calls in the DOM.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 403 Forbidden
Transfer-Encoding: chunked
Alt-Svc: h3=":443"; ma=86400
Cache-Control: private, max-age=0, no-store, no-cache, must-revalidate, post-check=0, pre-check=0
Cf-Ray: a6d072fdfe7dd1e8-MCT
Connection: keep-alive
Content-Type: text/html; charset=UTF-8
Date: Sun, 20 Dec 2026 17:43:25 GMT
Expires: Thu, 01 Jan 1970 00:00:01 GMT
Nel: {"report_to":"cf-nel","success_fraction":0.0,"max_age":604800}
Referrer-Policy: same-origin
Report-To: {"group":"cf-nel","max_age":604800,"endpoints":[{"url":"https://a.nel.cloudflare.com/report/v4?s=K7LYYTEDcwepAdsqQdRTqAkHzsT6LsoU3Dz30ltl9OQLjnsa188CA7d34UpaCeyB6lvlnyzABxKM8%2Bn%2BmKY%2FppdDCJo2WvewI5YHBMl68m7f0qOgqSu8vzUnElRE4HszQcimLq7o"}]}
Server: cloudflare
Speculation-Rules: "/cdn-cgi/speculation"
X-Frame-Options: SAMEORIGIN

<!DOCTYPE html>
<!--[if lt IE 7]> <html class="no-js ie6 oldie" lang="en-US"> <![endif]-->
<!--[if IE 7]>    <html class="no-js ie7 oldie" lang="en-US"> <![endif]-->
<!--[if IE 8]>    <html class="no-js ie8 oldie" lang="en-US"> <![endif]-->
<!--[if gt IE 8]><!--> <html class="no-js" lang="en-US"> <!--<![endif]-->
<head>
<title>Attention Required! | Cloudflare</title>
<meta charset="UTF-8" />
<meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
<meta http-equiv="X-UA-Compatible" content="IE=Edge" />
<meta name="robots" content="noindex, nofollow" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<link rel="stylesheet" id="cf_styles-css" href="/cdn-cgi/styles/cf.errors.css" />
<!--[if lt IE 9]><link rel="stylesheet" id='cf_styles-ie-css' href="/cdn-cgi/styles/cf.errors.ie.css" /><![endif]-->
<style>body{margin:0;padding:0}</style>


<!--[if gte IE 10]><!-->
<script>
  if (!navigator.cookieEnabled) {
    window.addEventListener('DOMContentLoaded', function () {
      var cookieEl = document.getElementById('cookie-alert');
      cookieEl.style.display = 'block';
    })
  }
</script>
<!--<![endif]-->

</head>
<body>
  <div id="cf-wrapper">
    <d

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Attention Required! | Cloudflare


- **ID:** 1328dd32f8c9

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** httpx

- **Location:** https://aljhospital.com

- **Description:** httpx probe: server: cloudflare; tech: Cloudflare, Cloudflare Browser Insights, HTTP/3; status: 403

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



### [informational] Attention Required! | Cloudflare


- **ID:** 8fe915598ea6

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** httpx

- **Location:** https://www.aljhospital.com

- **Description:** httpx probe: server: cloudflare; tech: Cloudflare, Cloudflare Browser Insights, HTTP/3; status: 403

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



### [informational] CDN-fronted hosts (Cloudflare): 2


- **ID:** 46d176553ac9

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** origin-exposure

- **Location:** aljhospital.com

- **Description:** These host(s) resolve to Cloudflare: aljhospital.com, www.aljhospital.com. Ports and TLS observed on them (e.g. 53/80/443/8080/8443) belong to the Cloudflare edge, NOT the origin server — do not read them as origin exposure. Origin status: a candidate origin IP was found in the target's own public data (see the exposed-origin finding).

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Confirm the origin only accepts CDN traffic; port/TLS results on fronted hosts reflect the CDN edge, not the origin.



### [informational] DKIM Record - Detection


- **ID:** 7c33673ee3cf

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 26165
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;default._domainkey.aljhospital.com.	IN	 TXT


- **Description:** A DKIM (DomainKeys Identified Mail) TXT record was detected. DKIM is an email authentication method that allows the receiver to check that an email claimed to have come from a specific domain was indeed authorized by the owner of that domain.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 26165
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;default._domainkey.aljhospital.com.	IN	 TXT

;; ANSWER SECTION:
default._domainkey.aljhospital.com.	14400	IN	TXT	"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtWc+2STiOZjJUctxTltF3+E6V5f0G0B6dlS96K3bGCQsvnHyII6WWrPdTy+TnjF4M1xwT7U+WuvZjdMXz02S2T02xSOL4GkZTQsU5BhrSrLA1f+g16sC5nG+c8XttRfZQ9+KthG6xKnywpo46qmsINqnfV1C3tYP5DHWUe4j/kNMQ+qWfZsJadC7vVE0q/4bI" "hBbGSLSnC7SBFcKUNh7EphB9us/EzN+Ctb1Xm0AulcuglpwVVN5nYyd2owLeXrdc19mScMnBWz0FUPCWjv2I3IkIg2LiHdJB9AYWT5jNLv3wly3QkCTC/m7vjszymN9i18rMHnD39PNiwcTZ6GhpQIDAQAB;"

;; AUTHORITY SECTION:
aljhospital.com.	85775	IN	NS	kehlani.ns.cloudflare.com.
aljhospital.com.	85775	IN	NS	arnold.ns.cloudflare.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] DNS DMARC - Detect


- **ID:** 65ab6a94cb1f

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 17603
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;_dmarc.aljhospital.com.	IN	 TXT


- **Description:** DNS DMARC information was detected.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 17603
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;_dmarc.aljhospital.com.	IN	 TXT

;; ANSWER SECTION:
_dmarc.aljhospital.com.	300	IN	TXT	"v=DMARC1; p=none; rua=mailto:8419776f75764c318cbf677d6645fac1@dmarc-reports.cloudflare.net"

;; AUTHORITY SECTION:
aljhospital.com.	85775	IN	NS	arnold.ns.cloudflare.com.
aljhospital.com.	85775	IN	NS	kehlani.ns.cloudflare.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] DNS TXT Record Detected


- **ID:** 7d0cdeddb1a1

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 51641
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;aljhospital.com.	IN	 TXT


- **Description:** A DNS TXT record was detected. The TXT record lets a domain admin leave notes on a DNS server.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 51641
;; flags: qr rd ra; QUERY: 1, ANSWER: 5, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;aljhospital.com.	IN	 TXT

;; ANSWER SECTION:
aljhospital.com.	1798	IN	TXT	"google-site-verification=gWX-L7OGByVW7LtXcfSofvsCsuEzE-4gxKk-7U1pgiM"
aljhospital.com.	1798	IN	TXT	"v=spf1 include:spf.protection.outlook.com -all"
aljhospital.com.	1798	IN	TXT	"_qmtsn1y1wckunw4v82fiatk4iouw6ob"
aljhospital.com.	1798	IN	TXT	"facebook-domain-verification=euko9vo6o5gz9vvomezmbdw8qepdad"
aljhospital.com.	1798	IN	TXT	"globalsign-domain-verification=BC3CA3F967F651646BF79712C0DA0692"

;; AUTHORITY SECTION:
aljhospital.com.	85771	IN	NS	kehlani.ns.cloudflare.com.
aljhospital.com.	85771	IN	NS	arnold.ns.cloudflare.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] DNS WAF Detection


- **ID:** 38461c62478d

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 56283
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;aljhospital.com.	IN	 NS


- **Description:** A DNS WAF was detected.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 56283
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;aljhospital.com.	IN	 NS

;; ANSWER SECTION:
aljhospital.com.	86400	IN	NS	kehlani.ns.cloudflare.com.
aljhospital.com.	86400	IN	NS	arnold.ns.cloudflare.com.

;; AUTHORITY SECTION:
aljhospital.com.	86400	IN	NS	arnold.ns.cloudflare.com.
aljhospital.com.	86400	IN	NS	kehlani.ns.cloudflare.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] Deprecated SSL/TLS Protocols - Detect


- **ID:** d1a6a57fbf6f

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** aljhospital.com:443

- **Description:** The service accepts one or more deprecated SSL/TLS protocol versions: SSL 2.0, SSL 3.0, TLS 1.0 or TLS 1.1. These versions are prohibited or deprecated (RFC 6176, RFC 7568, RFC 8996) and are affected by known weaknesses such as DROWN and POODLE.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Disable SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 and only allow TLS 1.2 and TLS 1.3.


- **References:** [CWE-327](https://cwe.mitre.org/data/definitions/327.html)



### [informational] Deprecated SSL/TLS Protocols - Detect


- **ID:** 89eb6807e3f2

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** aljhospital.com:443

- **Description:** The service accepts one or more deprecated SSL/TLS protocol versions: SSL 2.0, SSL 3.0, TLS 1.0 or TLS 1.1. These versions are prohibited or deprecated (RFC 6176, RFC 7568, RFC 8996) and are affected by known weaknesses such as DROWN and POODLE.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Disable SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 and only allow TLS 1.2 and TLS 1.3.


- **References:** [CWE-327](https://cwe.mitre.org/data/definitions/327.html)



### [informational] Deprecated SSL/TLS Protocols - Detect


- **ID:** 0e1167239e40

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.aljhospital.com:443

- **Description:** The service accepts one or more deprecated SSL/TLS protocol versions: SSL 2.0, SSL 3.0, TLS 1.0 or TLS 1.1. These versions are prohibited or deprecated (RFC 6176, RFC 7568, RFC 8996) and are affected by known weaknesses such as DROWN and POODLE.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Disable SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 and only allow TLS 1.2 and TLS 1.3.


- **References:** [CWE-327](https://cwe.mitre.org/data/definitions/327.html)



### [informational] Deprecated SSL/TLS Protocols - Detect


- **ID:** 04a82ba5b8f0

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.aljhospital.com:443

- **Description:** The service accepts one or more deprecated SSL/TLS protocol versions: SSL 2.0, SSL 3.0, TLS 1.0 or TLS 1.1. These versions are prohibited or deprecated (RFC 6176, RFC 7568, RFC 8996) and are affected by known weaknesses such as DROWN and POODLE.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Disable SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 and only allow TLS 1.2 and TLS 1.3.


- **References:** [CWE-327](https://cwe.mitre.org/data/definitions/327.html)



### [informational] Detect SSL Certificate Issuer


- **ID:** 2a43b9a03db5

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** aljhospital.com:443

- **Description:** Extract the issuer's organization from the target's certificate. Issuers are entities which sign and distribute certificates.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Detect SSL Certificate Issuer


- **ID:** bca530b01b53

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.aljhospital.com:443

- **Description:** Extract the issuer's organization from the target's certificate. Issuers are entities which sign and distribute certificates.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Email Service Detector


- **ID:** 73465d5bdfd4

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 64677
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;aljhospital.com.	IN	 MX


- **Description:** An email service was detected. Check the email service or spam filter that is used for a domain.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 64677
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;aljhospital.com.	IN	 MX

;; ANSWER SECTION:
aljhospital.com.	3600	IN	MX	0 aljhospital-com.mail.protection.outlook.com.

;; AUTHORITY SECTION:
aljhospital.com.	85775	IN	NS	kehlani.ns.cloudflare.com.
aljhospital.com.	85775	IN	NS	arnold.ns.cloudflare.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] HTTP Missing Security Headers


- **ID:** 3fd543423e41

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: vpn.aljhospital.com
User-Agent: Mozilla/5.0 (Macintosh: Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 17:31:57 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-035743"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 95dcccec0c31

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: vpn.aljhospital.com
User-Agent: Mozilla/5.0 (Macintosh: Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 17:31:57 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-035743"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 703658112971

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: vpn.aljhospital.com
User-Agent: Mozilla/5.0 (Macintosh: Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 17:31:57 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-035743"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** a000e7101691

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: vpn.aljhospital.com
User-Agent: Mozilla/5.0 (Macintosh: Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 17:31:57 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-035743"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 3b8235e60977

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: vpn.aljhospital.com
User-Agent: Mozilla/5.0 (Macintosh: Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 17:31:57 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-035743"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 516d6648597d

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: vpn.aljhospital.com
User-Agent: Mozilla/5.0 (Macintosh: Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 17:31:57 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-035743"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** ede35bd8938a

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: vpn.aljhospital.com
User-Agent: Mozilla/5.0 (Macintosh: Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 17:31:57 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-035743"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** d8ea9d56596c

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: vpn.aljhospital.com
User-Agent: Mozilla/5.0 (Macintosh: Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 17:31:57 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-035743"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 6b539e4abc4a

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: vpn.aljhospital.com
User-Agent: Mozilla/5.0 (Macintosh: Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 17:31:57 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-035743"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] HTTP Missing Security Headers


- **ID:** 6ba2961520eb

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: vpn.aljhospital.com
User-Agent: Mozilla/5.0 (Macintosh: Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Description:** This template searches for missing HTTP security headers. The impact of these missing headers can vary.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 17:31:57 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-035743"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-693](https://cwe.mitre.org/data/definitions/693.html)



### [informational] Host in scope via cert SAN: aljhospital.com


- **ID:** d3a3319c1795

- **Severity:** informational

- **Confidence:** 0.60

- **Status:** candidate

- **Source:** httpx

- **Location:** aljhospital.com

- **Description:** Discovered host aljhospital.com via the TLS certificate's SAN list; it is in scope (matches domain 'aljhospital.com') and is a candidate for probing.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



### [informational] Live host: http://vpn.aljhospital.com


- **ID:** d2865feb1225

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** httpx

- **Location:** http://vpn.aljhospital.com

- **Description:** httpx probe: server: BaseHTTP/0.6 Python/3.14.7; tech: Python:3.14.7; status: 429

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



### [informational] MX Record Detection


- **ID:** 38c348f4f600

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 64677
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;aljhospital.com.	IN	 MX


- **Description:** An MX record was detected. MX records direct emails to a mail exchange server.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 64677
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;aljhospital.com.	IN	 MX

;; ANSWER SECTION:
aljhospital.com.	3600	IN	MX	0 aljhospital-com.mail.protection.outlook.com.

;; AUTHORITY SECTION:
aljhospital.com.	85775	IN	NS	kehlani.ns.cloudflare.com.
aljhospital.com.	85775	IN	NS	arnold.ns.cloudflare.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] NS Record Detection


- **ID:** 2b32cca5f268

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 62136
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;aljhospital.com.	IN	 NS


- **Description:** An NS record was detected. An NS record delegates a subdomain to a set of name servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 62136
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;aljhospital.com.	IN	 NS

;; ANSWER SECTION:
aljhospital.com.	85774	IN	NS	arnold.ns.cloudflare.com.
aljhospital.com.	85774	IN	NS	kehlani.ns.cloudflare.com.

;; AUTHORITY SECTION:
aljhospital.com.	85774	IN	NS	kehlani.ns.cloudflare.com.
aljhospital.com.	85774	IN	NS	arnold.ns.cloudflare.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.

- **References:** [CWE-200](https://cwe.mitre.org/data/definitions/200.html)



### [informational] Open port 443/tcp on aljhospital.com


- **ID:** cc2429ac841a

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** aljhospital.com:443/tcp

- **Description:** connect scan: 443/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 443/tcp on www.aljhospital.com


- **ID:** 81c634194292

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** www.aljhospital.com:443/tcp

- **Description:** connect scan: 443/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 53/tcp on aljhospital.com


- **ID:** 3f53ca556da8

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** aljhospital.com:53/tcp

- **Description:** connect scan: 53/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 53/tcp on vpn.aljhospital.com


- **ID:** a8dfb3656829

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** vpn.aljhospital.com:53/tcp

- **Description:** connect scan: 53/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 53/tcp on www.aljhospital.com


- **ID:** 29650ce5173d

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** www.aljhospital.com:53/tcp

- **Description:** connect scan: 53/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 80/tcp on aljhospital.com


- **ID:** 05178de8d3be

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** aljhospital.com:80/tcp

- **Description:** connect scan: 80/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 80/tcp on www.aljhospital.com


- **ID:** b873e69e3068

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** www.aljhospital.com:80/tcp

- **Description:** connect scan: 80/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 8080/tcp on aljhospital.com


- **ID:** e0f47805bed9

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** aljhospital.com:8080/tcp

- **Description:** connect scan: 8080/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 8080/tcp on www.aljhospital.com


- **ID:** 58117fdd3412

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** www.aljhospital.com:8080/tcp

- **Description:** connect scan: 8080/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 8443/tcp on aljhospital.com


- **ID:** b6815f5590a3

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** aljhospital.com:8443/tcp

- **Description:** connect scan: 8443/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] Open port 8443/tcp on www.aljhospital.com


- **ID:** 23884fa012be

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** portscan

- **Location:** www.aljhospital.com:8443/tcp

- **Description:** connect scan: 8443/tcp open (via scope SOCKS5 proxy)

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review open ports; no immediate action required.



### [informational] SPF Record - Detection


- **ID:** 8c692de9e642

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** ;; opcode: QUERY, status: NOERROR, id: 51641
;; flags: rd ad; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags:; udp: 4096

;; QUESTION SECTION:
;aljhospital.com.	IN	 TXT


- **Description:** An SPF TXT record was detected

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** ;; opcode: QUERY, status: NOERROR, id: 51641
;; flags: qr rd ra; QUERY: 1, ANSWER: 5, AUTHORITY: 2, ADDITIONAL: 0

;; QUESTION SECTION:
;aljhospital.com.	IN	 TXT

;; ANSWER SECTION:
aljhospital.com.	1798	IN	TXT	"google-site-verification=gWX-L7OGByVW7LtXcfSofvsCsuEzE-4gxKk-7U1pgiM"
aljhospital.com.	1798	IN	TXT	"v=spf1 include:spf.protection.outlook.com -all"
aljhospital.com.	1798	IN	TXT	"_qmtsn1y1wckunw4v82fiatk4iouw6ob"
aljhospital.com.	1798	IN	TXT	"facebook-domain-verification=euko9vo6o5gz9vvomezmbdw8qepdad"
aljhospital.com.	1798	IN	TXT	"globalsign-domain-verification=BC3CA3F967F651646BF79712C0DA0692"

;; AUTHORITY SECTION:
aljhospital.com.	85771	IN	NS	kehlani.ns.cloudflare.com.
aljhospital.com.	85771	IN	NS	arnold.ns.cloudflare.com.


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] SSL DNS Names


- **ID:** 8dde12c465b1

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** aljhospital.com:443

- **Description:** Extract the Subject Alternative Name (SAN) from the target's certificate. SAN facilitates the usage of additional hostnames with the same certificate.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] SSL DNS Names


- **ID:** 58797e639cb0

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.aljhospital.com:443

- **Description:** Extract the Subject Alternative Name (SAN) from the target's certificate. SAN facilitates the usage of additional hostnames with the same certificate.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Subdomain in scope: vpn.aljhospital.com


- **ID:** 5cdf6064ebad

- **Severity:** informational

- **Confidence:** 0.60

- **Status:** candidate

- **Source:** subdomains

- **Location:** vpn.aljhospital.com

- **Description:** Resolved in-scope subdomain vpn.aljhospital.com (37.224.117.211) discovered via dns-brute; added to the probe set.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Subdomain in scope: www.aljhospital.com


- **ID:** 3116b1996fd4

- **Severity:** informational

- **Confidence:** 0.60

- **Status:** candidate

- **Source:** subdomains

- **Location:** www.aljhospital.com

- **Description:** Resolved in-scope subdomain www.aljhospital.com (104.21.47.164, 172.67.149.53, 2606:4700:3030::ac43:9535, 2606:4700:3035::6815:2fa4) discovered via dns-brute; added to the probe set.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] TLS Version - Detect


- **ID:** 7312eb53a4e0

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** aljhospital.com:443

- **Description:** TLS version detection is a security process used to determine the version of the Transport Layer Security (TLS) protocol used by a computer or server.
It is important to detect the TLS version in order to ensure secure communication between two computers or servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] TLS Version - Detect


- **ID:** d2a1fc49f97e

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** aljhospital.com:443

- **Description:** TLS version detection is a security process used to determine the version of the Transport Layer Security (TLS) protocol used by a computer or server.
It is important to detect the TLS version in order to ensure secure communication between two computers or servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] TLS Version - Detect


- **ID:** 1bee3b494501

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** aljhospital.com:443

- **Description:** TLS version detection is a security process used to determine the version of the Transport Layer Security (TLS) protocol used by a computer or server.
It is important to detect the TLS version in order to ensure secure communication between two computers or servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] TLS Version - Detect


- **ID:** c7a79a31d07a

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** aljhospital.com:443

- **Description:** TLS version detection is a security process used to determine the version of the Transport Layer Security (TLS) protocol used by a computer or server.
It is important to detect the TLS version in order to ensure secure communication between two computers or servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] TLS Version - Detect


- **ID:** 70c34b7a1dbf

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.aljhospital.com:443

- **Description:** TLS version detection is a security process used to determine the version of the Transport Layer Security (TLS) protocol used by a computer or server.
It is important to detect the TLS version in order to ensure secure communication between two computers or servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] TLS Version - Detect


- **ID:** 26b8e133a511

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.aljhospital.com:443

- **Description:** TLS version detection is a security process used to determine the version of the Transport Layer Security (TLS) protocol used by a computer or server.
It is important to detect the TLS version in order to ensure secure communication between two computers or servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] TLS Version - Detect


- **ID:** a72c523e69ef

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.aljhospital.com:443

- **Description:** TLS version detection is a security process used to determine the version of the Transport Layer Security (TLS) protocol used by a computer or server.
It is important to detect the TLS version in order to ensure secure communication between two computers or servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] TLS Version - Detect


- **ID:** 4a8943d1f707

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.aljhospital.com:443

- **Description:** TLS version detection is a security process used to determine the version of the Transport Layer Security (TLS) protocol used by a computer or server.
It is important to detect the TLS version in order to ensure secure communication between two computers or servers.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Wappalyzer Technology Detection


- **ID:** 1e402e8b3cf4

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: vpn.aljhospital.com
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_10) AppleWebKit/537.36 (KHTML, like Gecko) Version/8.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 429 Too Many Requests
Content-Length: 51
Content-Type: application/json
Date: Sun, 20 Dec 2026 17:31:40 GMT
Server: BaseHTTP/0.6 Python/3.14.7

{"error": "rate limit", "evidence_id": "ev-035066"}

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Wappalyzer Technology Detection


- **ID:** c966c2df6420

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** GET / HTTP/1.1
Host: www.aljhospital.com
User-Agent: Mozilla/5.0 (ZZ; Linux i686) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36
Accept: */*
Accept-Language: en
Accept-Encoding: gzip



- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Response:** HTTP/1.1 403 Forbidden
Transfer-Encoding: chunked
Alt-Svc: h3=":443"; ma=86400
Cache-Control: private, max-age=0, no-store, no-cache, must-revalidate, post-check=0, pre-check=0
Cf-Ray: a6d073dd4ceaf9d9-MCT
Connection: keep-alive
Content-Type: text/html; charset=UTF-8
Date: Sun, 20 Dec 2026 17:44:00 GMT
Expires: Thu, 01 Jan 1970 00:00:01 GMT
Nel: {"report_to":"cf-nel","success_fraction":0.0,"max_age":604800}
Referrer-Policy: same-origin
Report-To: {"group":"cf-nel","max_age":604800,"endpoints":[{"url":"https://a.nel.cloudflare.com/report/v4?s=adpoAS5mv1Bzuhp1PvOp%2BwrUl78FEFye8rGQY%2BUzsYa%2Fu3v0oXPuFBEwB7Cyl9YkH4qvaI2l42P8kXzfydqNDZclSwiW3zUhYYCEhL%2F%2FtY2iJINdjwL11FrNYp%2BI0qmNchHA37q2"}]}
Server: cloudflare
Speculation-Rules: "/cdn-cgi/speculation"
X-Frame-Options: SAMEORIGIN

<!DOCTYPE html>
<!--[if lt IE 7]> <html class="no-js ie6 oldie" lang="en-US"> <![endif]-->
<!--[if IE 7]>    <html class="no-js ie7 oldie" lang="en-US"> <![endif]-->
<!--[if IE 8]>    <html class="no-js ie8 oldie" lang="en-US"> <![endif]-->
<!--[if gt IE 8]><!--> <html class="no-js" lang="en-US"> <!--<![endif]-->
<head>
<title>Attention Required! | Cloudflare</title>
<meta charset="UTF-8" />
<meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
<meta http-equiv="X-UA-Compatible" content="IE=Edge" />
<meta name="robots" content="noindex, nofollow" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<link rel="stylesheet" id="cf_styles-css" href="/cdn-cgi/styles/cf.errors.css" />
<!--[if lt IE 9]><link rel="stylesheet" id='cf_styles-ie-css' href="/cdn-cgi/styles/cf.errors.ie.css" /><![endif]-->
<style>body{margin:0;padding:0}</style>


<!--[if gte IE 10]><!-->
<script>
  if (!navigator.cookieEnabled) {
    window.addEventListener('DOMContentLoaded', function () {
      var cookieEl = document.getElementById('cookie-alert');
      cookieEl.style.display = 'block';
    })
  }
</script>
<!--<![endif]-->

</head>
<body>
  <div id="cf-wrapper">


- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Wildcard TLS Certificate


- **ID:** f2050c6324de

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** aljhospital.com:443

- **Description:** Checks a sites certificate to see if there are wildcard CN or SAN entries.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Wildcard TLS Certificate


- **ID:** 52f43e51751e

- **Severity:** informational

- **Confidence:** 0.70

- **Status:** candidate

- **Source:** nuclei

- **Location:** www.aljhospital.com:443

- **Description:** Checks a sites certificate to see if there are wildcard CN or SAN entries.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed information; harden the configuration to limit exposure.



### [informational] Wildcard cert SAN observed: *.aljhospital.com


- **ID:** 9565ce131a79

- **Severity:** informational

- **Confidence:** 0.40

- **Status:** candidate

- **Source:** httpx

- **Location:** *.aljhospital.com

- **Description:** The certificate lists wildcard SAN *.aljhospital.com. A wildcard covers an open-ended name space and cannot be probed directly; recorded for awareness only.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



### [informational] Wildcard cert SAN observed: *.aljhospital.com


- **ID:** 4da77913f019

- **Severity:** informational

- **Confidence:** 0.40

- **Status:** candidate

- **Source:** httpx

- **Location:** *.aljhospital.com

- **Description:** The certificate lists wildcard SAN *.aljhospital.com. A wildcard covers an open-ended name space and cannot be probed directly; recorded for awareness only.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the disclosed service information; no immediate action required.



## Artifacts & Sensitivity Notice


Full PoC scripts, raw exploit request/response bodies, and raw tool output are stored under ``drag0n_run_artifacts/<run_id>/`` and are **NOT included inline** in this report — they can be sensitive. The exploit audit log is append-only, mode ``0600``, and git-ignored.


Artifacts directory: ``drag0n_run_artifacts/hos``


_Generated by drag0n 0.0.1_
