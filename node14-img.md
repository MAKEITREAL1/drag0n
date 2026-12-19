# drag0n Scan Report


- **Engagement:** YCTP assessment

- **Target(s):** k9a22b68d4ba21a33bc9a6c9f01bfda82.playat.flagyard.com, yctp.net, alraziuni.edu.ye, ust.edu.ye, localhost

- **Repo paths:** /home/MAKEITREAL/targets/YCTP, /home/MAKEITREAL/targets/juice-shop

- **Images:** node:*, yctp/*:*

- **Run ID:** node14-img

- **Timestamp:** 2026-12-19T14:41:18+00:00

- **Scan modes/tools:** drag0n_engine.operator, cve-rollup, grype


---


## Executive Summary


- **Total findings:** 272


| Severity | Count |

|----------|-------|

| Critical | 20 |

| High | 127 |

| Medium | 53 |

| Low | 25 |

| Informational | 47 |

| **Total** | **272** |



> Severities are each scanning tool's own rating, not a drag0n judgement. Configuration/hardening findings carry the scanner's hardening rating — a best-practice recommendation, not a confirmed exploitable vulnerability. Only findings with status "validated" have a reproducible, drag0n-confirmed proof.


- **LLM-verified findings:** 0


---


## Fix first — prioritized remediation


> Ordered by what to do first: drag0n-confirmed (validated) issues, then actively-exploited (CISA KEV), then severity and exploitation probability. Each item is one fix; a version upgrade clears all of that version's CVEs at once. This ranks the fixes; it does not re-rate severity.


1. **[critical]** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image and monitor for updates. — clears 2 (affects: image)

2. **[critical]** upgrade to 2.5.4 (affects: image)

3. **[critical]** Upgrade cross-spawn (currently 5.1.0) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s). (affects: image)

4. **[critical]** Upgrade git (currently 1:2.20.1-2+deb10u8) to 1:2.20.1-2+deb10u9 — one upgrade clears these 11 known CVE(s). (affects: image)

5. **[critical]** Upgrade git-man (currently 1:2.20.1-2+deb10u8) to 1:2.20.1-2+deb10u9 — one upgrade clears these 11 known CVE(s). (affects: image)

6. **[critical]** Upgrade libpython2.7-minimal (currently 2.7.16-2+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 27 known CVE(s). (affects: image)

7. **[critical]** Upgrade libpython2.7-stdlib (currently 2.7.16-2+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 27 known CVE(s). (affects: image)

8. **[critical]** Upgrade libpython3.7-minimal (currently 3.7.3-2+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 25 known CVE(s). (affects: image)

9. **[critical]** Upgrade libpython3.7-stdlib (currently 3.7.3-2+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 25 known CVE(s). (affects: image)

10. **[critical]** Upgrade libssl-dev (currently 1.1.1n-0+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 10 known CVE(s). (affects: image)

11. **[critical]** Upgrade libssl1.1 (currently 1.1.1n-0+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 10 known CVE(s). (affects: image)

12. **[critical]** Upgrade node (currently 14.21.3) to a patched release (see per-CVE fixes) — one upgrade clears these 73 known CVE(s). (affects: image)


---


## Scope & Methodology


- **Target(s):** k9a22b68d4ba21a33bc9a6c9f01bfda82.playat.flagyard.com, yctp.net, alraziuni.edu.ye, ust.edu.ye, localhost

- **Repo paths:** /home/MAKEITREAL/targets/YCTP, /home/MAKEITREAL/targets/juice-shop

- **Images:** node:*, yctp/*:*



This assessment was produced by drag0n's deterministic pipeline: reconnaissance and asset discovery, finding ranking, targeted hunting, and — where authorized — scope-gated exploit confirmation. All target traffic is routed through a scope-enforcing proxy; a finding is marked validated only when a real, reproducible proof was obtained. Tools used in this run: drag0n_engine.operator, cve-rollup, grype.


Per-finding confidence reflects the detecting tool's own rating or reliability for that check, not a drag0n per-finding computation.


**Scan coverage:** Scanners that ran: grype. 


> ⚠ **Incomplete coverage — the following scanner(s) did not run, so their results are MISSING from this report. In the areas those scanners cover, absence of findings means untested, not clean:**
>

> - `trivy: trivy failed (exit 1, no usable output): 2026-12-19T17:31:25+03:00	FATAL	Fatal error	run error: image scan error: scan error: unable to initialize a scan service: unable to initialize artifact: unable to initialize container image: unable to find the specified image "node:14" in ["docker" "containerd" "podman" "remote"]: 4 errors occurred:
	* docker error: unable to inspect the image (node:14): Error response from daemon: No such image: node:14
	* containerd error: containerd socket not found: /run/containerd/containerd.sock
	* podman `


---


## Findings


Sorted critical → informational. PoC/request bodies are sensitive and are NOT included inline; full PoC scripts and raw tool output live in ``drag0n_run_artifacts/<run_id>/`` (see footer).


### Overview by rule


| Rule | Severity | Count |

|------|----------|-------|

| CVE-2023-45853 in zlib1g-dev | Critical | 1 |

| CVE-2024-38428 in wget | Critical | 1 |

| GHSA-fjxv-7rqg-78g4 in form-data | Critical | 1 |

| cross-spawn 5.1.0 — 3 known CVEs (dependency) | Critical | 1 |

| git 1:2.20.1-2+deb10u8 — 11 known CVEs (dependency) | Critical | 1 |

| git-man 1:2.20.1-2+deb10u8 — 11 known CVEs (dependency) | Critical | 1 |

| libpython2.7-minimal 2.7.16-2+deb10u1 — 27 known CVEs (dependency) | Critical | 1 |

| libpython2.7-stdlib 2.7.16-2+deb10u1 — 27 known CVEs (dependency) | Critical | 1 |

| libpython3.7-minimal 3.7.3-2+deb10u4 — 25 known CVEs (dependency) | Critical | 1 |

| libpython3.7-stdlib 3.7.3-2+deb10u4 — 25 known CVEs (dependency) | Critical | 1 |

| libssl-dev 1.1.1n-0+deb10u4 — 10 known CVEs (dependency) | Critical | 1 |

| libssl1.1 1.1.1n-0+deb10u4 — 10 known CVEs (dependency) | Critical | 1 |

| node 14.21.3 — 73 known CVEs (dependency) | Critical | 1 |

| openssh-client 1:7.9p1-10+deb10u2 — 16 known CVEs (dependency) | Critical | 1 |

| openssl 1.1.1n-0+deb10u4 — 10 known CVEs (dependency) | Critical | 1 |

| python2.7 2.7.16-2+deb10u1 — 27 known CVEs (dependency) | Critical | 1 |

| python2.7-minimal 2.7.16-2+deb10u1 — 27 known CVEs (dependency) | Critical | 1 |

| python3.7 3.7.3-2+deb10u4 — 25 known CVEs (dependency) | Critical | 1 |

| python3.7-minimal 3.7.3-2+deb10u4 — 25 known CVEs (dependency) | Critical | 1 |

| tar 4.4.19 — 26 known CVEs (dependency) | Critical | 1 |

| CVE-2019-12290 in libidn2-0 | High | 1 |

| CVE-2019-12290 in libidn2-dev | High | 1 |

| CVE-2022-1304 in comerr-dev | High | 1 |

| CVE-2022-1304 in e2fsprogs | High | 1 |

| CVE-2022-1304 in libcom-err2 | High | 1 |

| CVE-2022-1304 in libext2fs2 | High | 1 |

| CVE-2022-1304 in libss2 | High | 1 |

| CVE-2022-48622 in gir1.2-gdkpixbuf-2.0 | High | 1 |

| CVE-2022-48622 in libgdk-pixbuf2.0-0 | High | 1 |

| CVE-2022-48622 in libgdk-pixbuf2.0-bin | High | 1 |

| CVE-2022-48622 in libgdk-pixbuf2.0-common | High | 1 |

| CVE-2022-48622 in libgdk-pixbuf2.0-dev | High | 1 |

| CVE-2023-1999 in libwebp-dev | High | 1 |

| CVE-2023-1999 in libwebp6 | High | 1 |

| CVE-2023-1999 in libwebpdemux2 | High | 1 |

| CVE-2023-1999 in libwebpmux3 | High | 1 |

| CVE-2023-25193 in libharfbuzz0b | High | 1 |

| CVE-2023-4863 in libwebp-dev | High | 1 |

| CVE-2023-4863 in libwebp6 | High | 1 |

| CVE-2023-4863 in libwebpdemux2 | High | 1 |

| CVE-2023-4863 in libwebpmux3 | High | 1 |

| GHSA-2p57-rm9w-gvfp in ip | High | 1 |

| GHSA-93q8-gq69-wqmw in ansi-regex | High | 1 |

| GHSA-93q8-gq69-wqmw in ansi-regex | High | 1 |

| GHSA-c2qf-rxjj-qqgw in semver | High | 1 |

| GHSA-hmw2-7cc7-3qxx in form-data | High | 1 |

| GHSA-qr28-fpjm-wq7f in decode-uri-component | High | 1 |

| GHSA-rc47-6667-2j5j in http-cache-semantics | High | 1 |

| brace-expansion 1.1.11 — 8 known CVEs (dependency) | High | 1 |

| cpp-8 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| curl 7.64.0-4+deb10u5 — 15 known CVEs (dependency) | High | 1 |

| g++-8 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| gcc-8 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| gcc-8-base 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| imagemagick 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| imagemagick-6-common 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| imagemagick-6.q16 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| krb5-multidev 1.17-3+deb10u5 — 5 known CVEs (dependency) | High | 1 |

| libasan5 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libatomic1 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libc-bin 2.28-10+deb10u2 — 15 known CVEs (dependency) | High | 1 |

| libc-dev-bin 2.28-10+deb10u2 — 15 known CVEs (dependency) | High | 1 |

| libc6 2.28-10+deb10u2 — 15 known CVEs (dependency) | High | 1 |

| libc6-dev 2.28-10+deb10u2 — 15 known CVEs (dependency) | High | 1 |

| libcc1-0 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libcurl3-gnutls 7.64.0-4+deb10u5 — 15 known CVEs (dependency) | High | 1 |

| libcurl4 7.64.0-4+deb10u5 — 15 known CVEs (dependency) | High | 1 |

| libcurl4-openssl-dev 7.64.0-4+deb10u5 — 15 known CVEs (dependency) | High | 1 |

| libde265-0 1.0.11-0+deb10u4 — 8 known CVEs (dependency) | High | 1 |

| libexpat1 2.2.6-2+deb10u6 — 4 known CVEs (dependency) | High | 1 |

| libexpat1-dev 2.2.6-2+deb10u6 — 4 known CVEs (dependency) | High | 1 |

| libgcc-8-dev 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libgcc1 1:8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libgcrypt20 1.8.4-5+deb10u1 — 4 known CVEs (dependency) | High | 1 |

| libglib2.0-0 2.58.3-2+deb10u4 — 6 known CVEs (dependency) | High | 1 |

| libglib2.0-bin 2.58.3-2+deb10u4 — 6 known CVEs (dependency) | High | 1 |

| libglib2.0-data 2.58.3-2+deb10u4 — 6 known CVEs (dependency) | High | 1 |

| libglib2.0-dev 2.58.3-2+deb10u4 — 6 known CVEs (dependency) | High | 1 |

| libglib2.0-dev-bin 2.58.3-2+deb10u4 — 6 known CVEs (dependency) | High | 1 |

| libgnutls-dane0 3.6.7-4+deb10u10 — 3 known CVEs (dependency) | High | 1 |

| libgnutls-openssl27 3.6.7-4+deb10u10 — 3 known CVEs (dependency) | High | 1 |

| libgnutls28-dev 3.6.7-4+deb10u10 — 3 known CVEs (dependency) | High | 1 |

| libgnutls30 3.6.7-4+deb10u10 — 3 known CVEs (dependency) | High | 1 |

| libgnutlsxx28 3.6.7-4+deb10u10 — 3 known CVEs (dependency) | High | 1 |

| libgomp1 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libgssapi-krb5-2 1.17-3+deb10u5 — 5 known CVEs (dependency) | High | 1 |

| libgssrpc4 1.17-3+deb10u5 — 5 known CVEs (dependency) | High | 1 |

| libheif1 1.3.2-2~deb10u1 — 6 known CVEs (dependency) | High | 1 |

| libitm1 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libk5crypto3 1.17-3+deb10u5 — 5 known CVEs (dependency) | High | 1 |

| libkadm5clnt-mit11 1.17-3+deb10u5 — 5 known CVEs (dependency) | High | 1 |

| libkadm5srv-mit11 1.17-3+deb10u5 — 5 known CVEs (dependency) | High | 1 |

| libkdb5-9 1.17-3+deb10u5 — 5 known CVEs (dependency) | High | 1 |

| libkrb5-3 1.17-3+deb10u5 — 5 known CVEs (dependency) | High | 1 |

| libkrb5-dev 1.17-3+deb10u5 — 5 known CVEs (dependency) | High | 1 |

| libkrb5support0 1.17-3+deb10u5 — 5 known CVEs (dependency) | High | 1 |

| libldap-2.4-2 2.4.47+dfsg-3+deb10u7 — 5 known CVEs (dependency) | High | 1 |

| libldap-common 2.4.47+dfsg-3+deb10u7 — 5 known CVEs (dependency) | High | 1 |

| liblsan0 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libmagickcore-6-arch-config 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| libmagickcore-6-headers 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| libmagickcore-6.q16-6 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| libmagickcore-6.q16-6-extra 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| libmagickcore-6.q16-dev 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| libmagickcore-dev 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| libmagickwand-6-headers 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| libmagickwand-6.q16-6 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| libmagickwand-6.q16-dev 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| libmagickwand-dev 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency) | High | 1 |

| libmpx2 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libncurses-dev 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency) | High | 1 |

| libncurses5-dev 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency) | High | 1 |

| libncurses6 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency) | High | 1 |

| libncursesw5-dev 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency) | High | 1 |

| libncursesw6 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency) | High | 1 |

| libnghttp2-14 1.36.0-2+deb10u1 — 3 known CVEs (dependency) | High | 1 |

| libopenjp2-7 2.3.0-2+deb10u2 — 21 known CVEs (dependency) | High | 1 |

| libopenjp2-7-dev 2.3.0-2+deb10u2 — 21 known CVEs (dependency) | High | 1 |

| libperl5.28 5.28.1-6+deb10u1 — 4 known CVEs (dependency) | High | 1 |

| libpq-dev 11.19-0+deb10u1 — 7 known CVEs (dependency) | High | 1 |

| libpq5 11.19-0+deb10u1 — 7 known CVEs (dependency) | High | 1 |

| libquadmath0 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libsqlite3-0 3.27.2-3+deb10u2 — 11 known CVEs (dependency) | High | 1 |

| libsqlite3-dev 3.27.2-3+deb10u2 — 11 known CVEs (dependency) | High | 1 |

| libssh2-1 1.8.0-2.1 — 3 known CVEs (dependency) | High | 1 |

| libstdc++-8-dev 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libstdc++6 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libsystemd0 241-7~deb10u9 — 14 known CVEs (dependency) | High | 1 |

| libtiff-dev 4.1.0+git191117-2~deb10u7 — 30 known CVEs (dependency) | High | 1 |

| libtiff5 4.1.0+git191117-2~deb10u7 — 30 known CVEs (dependency) | High | 1 |

| libtiffxx5 4.1.0+git191117-2~deb10u7 — 30 known CVEs (dependency) | High | 1 |

| libtinfo6 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency) | High | 1 |

| libtsan0 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libubsan1 8.3.0-6 — 3 known CVEs (dependency) | High | 1 |

| libudev1 241-7~deb10u9 — 14 known CVEs (dependency) | High | 1 |

| libunbound8 1.9.0-2+deb10u3 — 16 known CVEs (dependency) | High | 1 |

| libx11-6 2:1.6.7-1+deb10u2 — 4 known CVEs (dependency) | High | 1 |

| libx11-data 2:1.6.7-1+deb10u2 — 4 known CVEs (dependency) | High | 1 |

| libx11-dev 2:1.6.7-1+deb10u2 — 4 known CVEs (dependency) | High | 1 |

| libxml2 2.9.4+dfsg1-7+deb10u5 — 10 known CVEs (dependency) | High | 1 |

| libxml2-dev 2.9.4+dfsg1-7+deb10u5 — 10 known CVEs (dependency) | High | 1 |

| minimatch 3.1.2 — 3 known CVEs (dependency) | High | 1 |

| ncurses-base 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency) | High | 1 |

| ncurses-bin 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency) | High | 1 |

| perl 5.28.1-6+deb10u1 — 4 known CVEs (dependency) | High | 1 |

| perl-base 5.28.1-6+deb10u1 — 4 known CVEs (dependency) | High | 1 |

| perl-modules-5.28 5.28.1-6+deb10u1 — 4 known CVEs (dependency) | High | 1 |

| CVE-2019-20795 in iproute2 | Medium | 1 |

| CVE-2021-31879 in wget | Medium | 1 |

| CVE-2021-46310 in libdjvulibre-dev | Medium | 1 |

| CVE-2021-46310 in libdjvulibre-text | Medium | 1 |

| CVE-2021-46310 in libdjvulibre21 | Medium | 1 |

| CVE-2021-46312 in libdjvulibre-dev | Medium | 1 |

| CVE-2021-46312 in libdjvulibre-text | Medium | 1 |

| CVE-2021-46312 in libdjvulibre21 | Medium | 1 |

| CVE-2022-33068 in libharfbuzz0b | Medium | 1 |

| CVE-2024-22365 in libpam-modules | Medium | 1 |

| CVE-2024-22365 in libpam-modules-bin | Medium | 1 |

| CVE-2024-22365 in libpam-runtime | Medium | 1 |

| CVE-2024-22365 in libpam0g | Medium | 1 |

| GHSA-2g4f-4pwh-qvx6 in ajv | Medium | 1 |

| GHSA-4mjr-xmp4-gh2g in qs | Medium | 1 |

| GHSA-6rw7-vpxm-498p in qs | Medium | 1 |

| GHSA-72xf-g2v4-qvf3 in tough-cookie | Medium | 1 |

| GHSA-c6wh-w8c3-cv3g in glob | Medium | 1 |

| GHSA-p8p7-x288-28g6 in request | Medium | 1 |

| GHSA-pfrx-2q88-qq97 in got | Medium | 1 |

| GHSA-rfgr-cjwv-66j6 in semver | Medium | 1 |

| GHSA-vcc3-ghjq-m6fr in decode-uri-component | Medium | 1 |

| GHSA-w5hq-g745-h8pq in uuid | Medium | 1 |

| bsdutils 1:2.33.1-0.1 — 3 known CVEs (dependency) | Medium | 1 |

| fdisk 2.33.1-0.1 — 3 known CVEs (dependency) | Medium | 1 |

| libblkid-dev 2.33.1-0.1 — 3 known CVEs (dependency) | Medium | 1 |

| libblkid1 2.33.1-0.1 — 3 known CVEs (dependency) | Medium | 1 |

| libelf1 0.176-1.1 — 3 known CVEs (dependency) | Medium | 1 |

| libfdisk1 2.33.1-0.1 — 3 known CVEs (dependency) | Medium | 1 |

| libjpeg-dev 1:1.5.2-2+deb10u1 — 5 known CVEs (dependency) | Medium | 1 |

| libjpeg62-turbo 1:1.5.2-2+deb10u1 — 5 known CVEs (dependency) | Medium | 1 |

| libjpeg62-turbo-dev 1:1.5.2-2+deb10u1 — 5 known CVEs (dependency) | Medium | 1 |

| libmariadb-dev 1:10.3.38-0+deb10u1 — 3 known CVEs (dependency) | Medium | 1 |

| libmariadb-dev-compat 1:10.3.38-0+deb10u1 — 3 known CVEs (dependency) | Medium | 1 |

| libmariadb3 1:10.3.38-0+deb10u1 — 3 known CVEs (dependency) | Medium | 1 |

| libmount-dev 2.33.1-0.1 — 3 known CVEs (dependency) | Medium | 1 |

| libmount1 2.33.1-0.1 — 3 known CVEs (dependency) | Medium | 1 |

| libpcre16-3 2:8.39-12 — 6 known CVEs (dependency) | Medium | 1 |

| libpcre3 2:8.39-12 — 6 known CVEs (dependency) | Medium | 1 |

| libpcre3-dev 2:8.39-12 — 6 known CVEs (dependency) | Medium | 1 |

| libpcre32-3 2:8.39-12 — 6 known CVEs (dependency) | Medium | 1 |

| libpcrecpp0v5 2:8.39-12 — 6 known CVEs (dependency) | Medium | 1 |

| libsmartcols1 2.33.1-0.1 — 3 known CVEs (dependency) | Medium | 1 |

| libuuid1 2.33.1-0.1 — 3 known CVEs (dependency) | Medium | 1 |

| libwmf-dev 0.2.8.4-14 — 4 known CVEs (dependency) | Medium | 1 |

| libwmf0.2-7 0.2.8.4-14 — 4 known CVEs (dependency) | Medium | 1 |

| login 1:4.5-1.1 — 6 known CVEs (dependency) | Medium | 1 |

| mariadb-common 1:10.3.38-0+deb10u1 — 3 known CVEs (dependency) | Medium | 1 |

| mount 2.33.1-0.1 — 3 known CVEs (dependency) | Medium | 1 |

| passwd 1:4.5-1.1 — 6 known CVEs (dependency) | Medium | 1 |

| tar 1.30+dfsg-6 — 5 known CVEs (dependency) | Medium | 1 |

| util-linux 2.33.1-0.1 — 3 known CVEs (dependency) | Medium | 1 |

| uuid-dev 2.33.1-0.1 — 3 known CVEs (dependency) | Medium | 1 |

| CVE-2016-2781 in coreutils | Low | 1 |

| CVE-2019-14855 in dirmngr | Low | 1 |

| CVE-2019-14855 in gnupg | Low | 1 |

| CVE-2019-14855 in gnupg-l10n | Low | 1 |

| CVE-2019-14855 in gnupg-utils | Low | 1 |

| CVE-2019-14855 in gpg | Low | 1 |

| CVE-2019-14855 in gpg-agent | Low | 1 |

| CVE-2019-14855 in gpg-wks-client | Low | 1 |

| CVE-2019-14855 in gpg-wks-server | Low | 1 |

| CVE-2019-14855 in gpgconf | Low | 1 |

| CVE-2019-14855 in gpgsm | Low | 1 |

| CVE-2019-14855 in gpgv | Low | 1 |

| CVE-2019-17543 in liblz4-1 | Low | 1 |

| CVE-2023-4016 in libprocps7 | Low | 1 |

| CVE-2023-4016 in procps | Low | 1 |

| GHSA-78xj-cgh5-2h22 in ip | Low | 1 |

| libcairo-gobject2 1.16.0-4+deb10u1 — 4 known CVEs (dependency) | Low | 1 |

| libcairo-script-interpreter2 1.16.0-4+deb10u1 — 4 known CVEs (dependency) | Low | 1 |

| libcairo2 1.16.0-4+deb10u1 — 4 known CVEs (dependency) | Low | 1 |

| libcairo2-dev 1.16.0-4+deb10u1 — 4 known CVEs (dependency) | Low | 1 |

| libcroco3 0.6.12-3 — 3 known CVEs (dependency) | Low | 1 |

| libopenexr-dev 2.2.1-4.1+deb10u2 — 5 known CVEs (dependency) | Low | 1 |

| libopenexr23 2.2.1-4.1+deb10u2 — 5 known CVEs (dependency) | Low | 1 |

| libsepol1 2.8-1 — 4 known CVEs (dependency) | Low | 1 |

| libsepol1-dev 2.8-1 — 4 known CVEs (dependency) | Low | 1 |

| CVE-2008-1687 in m4 | Informational | 1 |

| CVE-2008-1688 in m4 | Informational | 1 |

| CVE-2008-4108 in libpython-stdlib | Informational | 1 |

| CVE-2008-4108 in libpython2-stdlib | Informational | 1 |

| CVE-2008-4108 in python | Informational | 1 |

| CVE-2008-4108 in python-minimal | Informational | 1 |

| CVE-2008-4108 in python2 | Informational | 1 |

| CVE-2008-4108 in python2-minimal | Informational | 1 |

| CVE-2011-3374 in apt | Informational | 1 |

| CVE-2011-3374 in libapt-pkg5.0 | Informational | 1 |

| CVE-2012-2663 in libxtables12 | Informational | 1 |

| CVE-2015-9019 in libxslt1-dev | Informational | 1 |

| CVE-2015-9019 in libxslt1.1 | Informational | 1 |

| CVE-2017-18018 in coreutils | Informational | 1 |

| CVE-2017-9937 in libjbig-dev | Informational | 1 |

| CVE-2017-9937 in libjbig0 | Informational | 1 |

| CVE-2018-1000654 in libtasn1-6 | Informational | 1 |

| CVE-2018-1000654 in libtasn1-6-dev | Informational | 1 |

| CVE-2019-11360 in libxtables12 | Informational | 1 |

| CVE-2019-18276 in bash | Informational | 1 |

| CVE-2019-8457 in libdb5.3 | Informational | 1 |

| CVE-2019-8457 in libdb5.3-dev | Informational | 1 |

| CVE-2019-9893 in libseccomp2 | Informational | 1 |

| CVE-2021-4217 in unzip | Informational | 1 |

| CVE-2022-31782 in libfreetype6 | Informational | 1 |

| CVE-2022-31782 in libfreetype6-dev | Informational | 1 |

| CVE-2022-3219 in dirmngr | Informational | 1 |

| CVE-2022-3219 in gnupg | Informational | 1 |

| CVE-2022-3219 in gnupg-l10n | Informational | 1 |

| CVE-2022-3219 in gnupg-utils | Informational | 1 |

| CVE-2022-3219 in gpg | Informational | 1 |

| CVE-2022-3219 in gpg-agent | Informational | 1 |

| CVE-2022-3219 in gpg-wks-client | Informational | 1 |

| CVE-2022-3219 in gpg-wks-server | Informational | 1 |

| CVE-2022-3219 in gpgconf | Informational | 1 |

| CVE-2022-3219 in gpgsm | Informational | 1 |

| CVE-2022-3219 in gpgv | Informational | 1 |

| CVE-2022-41409 in libpcre2-8-0 | Informational | 1 |

| CVE-2023-37769 in libpixman-1-0 | Informational | 1 |

| CVE-2023-37769 in libpixman-1-dev | Informational | 1 |

| binutils 2.31.1-16 — 89 known CVEs (dependency) | Informational | 1 |

| binutils-common 2.31.1-16 — 89 known CVEs (dependency) | Informational | 1 |

| binutils-x86-64-linux-gnu 2.31.1-16 — 89 known CVEs (dependency) | Informational | 1 |

| libbinutils 2.31.1-16 — 89 known CVEs (dependency) | Informational | 1 |

| libpng-dev 1.6.36-6 — 4 known CVEs (dependency) | Informational | 1 |

| libpng16-16 1.6.36-6 — 4 known CVEs (dependency) | Informational | 1 |

| patch 2.7.6-3+deb10u1 — 4 known CVEs (dependency) | Informational | 1 |



### [critical] CVE-2023-45853 in zlib1g-dev


- **ID:** 6f36d8fb98a5

- **Severity:** critical — **CVSS:** 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** zlib1g-dev 1:1.2.11.dfsg-1+deb10u2

- **Description:** MiniZip in zlib through 1.3 has an integer overflow and resultant heap-based buffer overflow in zipOpenNewFileInZip4_64 via a long filename, comment, or extra field. NOTE: MiniZip is not a supported part of the zlib product. NOTE: pyminizip through 0.2.6 is also vulnerable because it bundles an affected zlib version, and exposes the applicable MiniZip code through its compress API.

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image and monitor for updates.

- **References:** [CWE-190](https://cwe.mitre.org/data/definitions/190.html), [CVE-2023-45853](https://nvd.nist.gov/vuln/detail/CVE-2023-45853)



### [critical] CVE-2024-38428 in wget


- **ID:** 25112164ce34

- **Severity:** critical — **CVSS:** 9.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** wget 1.20.1-1.1

- **Description:** url.c in GNU Wget through 1.24.5 mishandles semicolons in the userinfo subcomponent of a URI, and thus there may be insecure behavior in which data that was supposed to be in the userinfo subcomponent is misinterpreted to be part of the host subcomponent.

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image and monitor for updates.

- **References:** [CWE-436](https://cwe.mitre.org/data/definitions/436.html), [CVE-2024-38428](https://nvd.nist.gov/vuln/detail/CVE-2024-38428)



### [critical] GHSA-fjxv-7rqg-78g4 in form-data


- **ID:** 565ce1d97731

- **Severity:** critical — **CVSS:** 9.4 CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N (v4.0)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** form-data 2.3.3

- **Description:** form-data uses unsafe random function in form-data for choosing boundary

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** upgrade to 2.5.4

- **References:** [CWE-330](https://cwe.mitre.org/data/definitions/330.html), [GHSA-FJXV-7RQG-78G4](https://nvd.nist.gov/vuln/detail/GHSA-FJXV-7RQG-78G4)



### [critical] cross-spawn 5.1.0 — 3 known CVEs (dependency)


- **ID:** f7dbbae18c22

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency cross-spawn 5.1.0: 1 critical, 2 high. Fixed in: 6.0.7, 6.0.6, 6.0.8. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - GHSA-ghv9-86vm-4v8m [critical]

  - GHSA-3xgq-45jj-v275 [high]

  - GHSA-w3gc-668g-rf8f [high]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade cross-spawn (currently 5.1.0) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [critical] git 1:2.20.1-2+deb10u8 — 11 known CVEs (dependency)


- **ID:** 88d539b4b74b

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 11 known CVE(s) that trivy/grype report for the dependency git 1:2.20.1-2+deb10u8: 1 critical, 6 high, 2 low, 2 informational. Fixed in: 1:2.20.1-2+deb10u9. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (11):

  - CVE-2024-32002 [critical]

  - CVE-2023-25652 [high]

  - CVE-2023-29007 [high]

  - CVE-2019-1387 [high]

  - CVE-2024-32004 [high]

  - CVE-2024-32465 [high]

  - CVE-2024-32021 [high]

  - CVE-2023-25815 [low]

  - CVE-2024-32020 [low]

  - CVE-2022-24975 [informational]

  - CVE-2018-1000021 [informational]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade git (currently 1:2.20.1-2+deb10u8) to 1:2.20.1-2+deb10u9 — one upgrade clears these 11 known CVE(s).



### [critical] git-man 1:2.20.1-2+deb10u8 — 11 known CVEs (dependency)


- **ID:** a138a9c7ec86

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 11 known CVE(s) that trivy/grype report for the dependency git-man 1:2.20.1-2+deb10u8: 1 critical, 6 high, 2 low, 2 informational. Fixed in: 1:2.20.1-2+deb10u9. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (11):

  - CVE-2024-32002 [critical]

  - CVE-2023-25652 [high]

  - CVE-2023-29007 [high]

  - CVE-2019-1387 [high]

  - CVE-2024-32004 [high]

  - CVE-2024-32465 [high]

  - CVE-2024-32021 [high]

  - CVE-2023-25815 [low]

  - CVE-2024-32020 [low]

  - CVE-2022-24975 [informational]

  - CVE-2018-1000021 [informational]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade git-man (currently 1:2.20.1-2+deb10u8) to 1:2.20.1-2+deb10u9 — one upgrade clears these 11 known CVE(s).



### [critical] libpython2.7-minimal 2.7.16-2+deb10u1 — 27 known CVEs (dependency)


- **ID:** 1938ee74a728

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 27 known CVE(s) that trivy/grype report for the dependency libpython2.7-minimal 2.7.16-2+deb10u1: 2 critical, 11 high, 8 medium, 6 informational. Fixed in: 2.7.16-2+deb10u2, 2.7.16-2+deb10u3, 2.7.16-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (27):

  - CVE-2021-3177 [critical]

  - CVE-2022-48565 [critical]

  - CVE-2023-24329 [high]

  - CVE-2021-3737 [high]

  - CVE-2022-0391 [high]

  - CVE-2020-26116 [high]

  - CVE-2020-10735 [high]

  - CVE-2022-45061 [high]

  - CVE-2015-20107 [high]

  - CVE-2019-20907 [high]

  - CVE-2022-48560 [high]

  - CVE-2024-4032 [high]

  - CVE-2024-0397 [high]

  - CVE-2021-23336 [medium]

  - CVE-2020-8492 [medium]

  - CVE-2021-3733 [medium]

  - CVE-2021-4189 [medium]

  - CVE-2023-27043 [medium]

  - CVE-2022-48566 [medium]

  - CVE-2023-40217 [medium]

  - CVE-2024-0450 [medium]

  - CVE-2020-27619 [informational]

  - CVE-2019-9674 [informational]

  - CVE-2017-17522 [informational]

  - CVE-2019-18348 [informational]

  - CVE-2013-7040 [informational]

  - CVE-2021-28861 [informational]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade libpython2.7-minimal (currently 2.7.16-2+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 27 known CVE(s).



### [critical] libpython2.7-stdlib 2.7.16-2+deb10u1 — 27 known CVEs (dependency)


- **ID:** fda5b9bef8de

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 27 known CVE(s) that trivy/grype report for the dependency libpython2.7-stdlib 2.7.16-2+deb10u1: 2 critical, 11 high, 8 medium, 6 informational. Fixed in: 2.7.16-2+deb10u2, 2.7.16-2+deb10u3, 2.7.16-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (27):

  - CVE-2021-3177 [critical]

  - CVE-2022-48565 [critical]

  - CVE-2023-24329 [high]

  - CVE-2021-3737 [high]

  - CVE-2022-0391 [high]

  - CVE-2020-26116 [high]

  - CVE-2020-10735 [high]

  - CVE-2022-45061 [high]

  - CVE-2015-20107 [high]

  - CVE-2019-20907 [high]

  - CVE-2022-48560 [high]

  - CVE-2024-4032 [high]

  - CVE-2024-0397 [high]

  - CVE-2021-23336 [medium]

  - CVE-2020-8492 [medium]

  - CVE-2021-3733 [medium]

  - CVE-2021-4189 [medium]

  - CVE-2023-27043 [medium]

  - CVE-2022-48566 [medium]

  - CVE-2023-40217 [medium]

  - CVE-2024-0450 [medium]

  - CVE-2020-27619 [informational]

  - CVE-2019-9674 [informational]

  - CVE-2017-17522 [informational]

  - CVE-2019-18348 [informational]

  - CVE-2013-7040 [informational]

  - CVE-2021-28861 [informational]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade libpython2.7-stdlib (currently 2.7.16-2+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 27 known CVE(s).



### [critical] libpython3.7-minimal 3.7.3-2+deb10u4 — 25 known CVEs (dependency)


- **ID:** cec62f82c486

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 25 known CVE(s) that trivy/grype report for the dependency libpython3.7-minimal 3.7.3-2+deb10u4: 1 critical, 9 high, 7 medium, 8 informational. Fixed in: 3.7.3-2+deb10u5, 3.7.3-2+deb10u6, 3.7.3-2+deb10u7. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (25):

  - CVE-2022-48565 [critical]

  - CVE-2023-24329 [high]

  - CVE-2021-3737 [high]

  - CVE-2022-0391 [high]

  - CVE-2020-10735 [high]

  - CVE-2022-45061 [high]

  - CVE-2015-20107 [high]

  - CVE-2022-48560 [high]

  - CVE-2024-4032 [high]

  - CVE-2024-0397 [high]

  - CVE-2021-23336 [medium]

  - CVE-2021-3733 [medium]

  - CVE-2021-4189 [medium]

  - CVE-2023-27043 [medium]

  - CVE-2022-48566 [medium]

  - CVE-2023-40217 [medium]

  - CVE-2024-0450 [medium]

  - CVE-2020-27619 [informational]

  - CVE-2019-9674 [informational]

  - CVE-2017-17522 [informational]

  - CVE-2019-18348 [informational]

  - CVE-2021-28861 [informational]

  - CVE-2021-3426 [informational]

  - CVE-2022-48564 [informational]

  - CVE-2023-6597 [informational]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade libpython3.7-minimal (currently 3.7.3-2+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 25 known CVE(s).



### [critical] libpython3.7-stdlib 3.7.3-2+deb10u4 — 25 known CVEs (dependency)


- **ID:** 46567bb99093

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 25 known CVE(s) that trivy/grype report for the dependency libpython3.7-stdlib 3.7.3-2+deb10u4: 1 critical, 9 high, 7 medium, 8 informational. Fixed in: 3.7.3-2+deb10u5, 3.7.3-2+deb10u6, 3.7.3-2+deb10u7. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (25):

  - CVE-2022-48565 [critical]

  - CVE-2023-24329 [high]

  - CVE-2021-3737 [high]

  - CVE-2022-0391 [high]

  - CVE-2020-10735 [high]

  - CVE-2022-45061 [high]

  - CVE-2015-20107 [high]

  - CVE-2022-48560 [high]

  - CVE-2024-4032 [high]

  - CVE-2024-0397 [high]

  - CVE-2021-23336 [medium]

  - CVE-2021-3733 [medium]

  - CVE-2021-4189 [medium]

  - CVE-2023-27043 [medium]

  - CVE-2022-48566 [medium]

  - CVE-2023-40217 [medium]

  - CVE-2024-0450 [medium]

  - CVE-2020-27619 [informational]

  - CVE-2019-9674 [informational]

  - CVE-2017-17522 [informational]

  - CVE-2019-18348 [informational]

  - CVE-2021-28861 [informational]

  - CVE-2021-3426 [informational]

  - CVE-2022-48564 [informational]

  - CVE-2023-6597 [informational]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade libpython3.7-stdlib (currently 3.7.3-2+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 25 known CVE(s).



### [critical] libssl-dev 1.1.1n-0+deb10u4 — 10 known CVEs (dependency)


- **ID:** b8b1d2a9d841

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 10 known CVE(s) that trivy/grype report for the dependency libssl-dev 1.1.1n-0+deb10u4: 1 critical, 1 high, 8 medium. Fixed in: 1.1.1n-0+deb10u5, 1.1.1n-0+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (10):

  - CVE-2024-4741 [critical]

  - CVE-2023-0464 [high]

  - CVE-2023-2650 [medium]

  - CVE-2024-2511 [medium]

  - CVE-2023-3446 [medium]

  - CVE-2023-5678 [medium]

  - CVE-2024-0727 [medium]

  - CVE-2023-3817 [medium]

  - CVE-2023-0466 [medium]

  - CVE-2023-0465 [medium]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade libssl-dev (currently 1.1.1n-0+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 10 known CVE(s).



### [critical] libssl1.1 1.1.1n-0+deb10u4 — 10 known CVEs (dependency)


- **ID:** 9fe90563b942

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 10 known CVE(s) that trivy/grype report for the dependency libssl1.1 1.1.1n-0+deb10u4: 1 critical, 1 high, 8 medium. Fixed in: 1.1.1n-0+deb10u5, 1.1.1n-0+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (10):

  - CVE-2024-4741 [critical]

  - CVE-2023-0464 [high]

  - CVE-2023-2650 [medium]

  - CVE-2024-2511 [medium]

  - CVE-2023-3446 [medium]

  - CVE-2023-5678 [medium]

  - CVE-2024-0727 [medium]

  - CVE-2023-3817 [medium]

  - CVE-2023-0466 [medium]

  - CVE-2023-0465 [medium]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade libssl1.1 (currently 1.1.1n-0+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 10 known CVE(s).



### [critical] node 14.21.3 — 73 known CVEs (dependency)


- **ID:** 21247ab020e6

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 73 known CVE(s) that trivy/grype report for the dependency node 14.21.3: 2 critical, 29 high, 31 medium, 11 low. Fixed in: 11.0.0, 18.18.2, 18.20.1, 20.20.2, 20.20.0, 18.19.1 (+9 more). This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (73):

  - CVE-2026-111497 [critical]

  - CVE-2023-32002 [critical]

  - CVE-2023-44487 [high]

  - CVE-2024-27983 [high]

  - CVE-2026-21710 [high]

  - CVE-2025-59465 [high]

  - CVE-2025-55131 [high]

  - CVE-2024-22019 [high]

  - CVE-2023-32559 [high]

  - CVE-2023-32006 [high]

  - CVE-2026-48937 [high]

  - CVE-2026-123865 [high]

  - CVE-2023-46809 [high]

  - CVE-2023-38552 [high]

  - CVE-2026-21637 [high]

  - CVE-2026-143941 [high]

  - CVE-2026-123872 [high]

  - CVE-2025-23166 [high]

  - CVE-2026-105482 [high]

  - CVE-2026-143948 [high]

  - CVE-2025-59466 [high]

  - CVE-2026-123866 [high]

  - CVE-2026-56848 [high]

  - CVE-2024-21892 [high]

  - CVE-2026-56846 [high]

  - CVE-2026-143942 [high]

  - CVE-2026-106069 [high]

  - CVE-2026-143943 [high]

  - CVE-2026-123864 [high]

  - CVE-2026-48617 [high]

  - CVE-2026-58043 [high]

  - CVE-2026-106072 [medium]

  - CVE-2024-22025 [medium]

  - CVE-2025-23085 [medium]

  - CVE-2024-27982 [medium]

  - CVE-2024-22020 [medium]

  - CVE-2023-39333 [medium]

  - CVE-2026-143884 [medium]

  - CVE-2026-58040 [medium]

  - CVE-2026-123875 [medium]

  - CVE-2025-23167 [medium]

  - CVE-2026-144276 [medium]

  - CVE-2026-143940 [medium]

  - CVE-2026-143947 [medium]

  - CVE-2026-21714 [medium]

  - CVE-2026-144283 [medium]

  - CVE-2026-143937 [medium]

  - CVE-2026-143938 [medium]

  - CVE-2026-105481 [medium]

  - CVE-2026-58042 [medium]

  - CVE-2026-144277 [medium]

  - CVE-2026-21713 [medium]

  - CVE-2026-144275 [medium]

  - CVE-2026-106074 [medium]

  - CVE-2026-123877 [medium]

  - CVE-2026-21717 [medium]

  - CVE-2026-58041 [medium]

  - CVE-2026-123867 [medium]

  - CVE-2026-58045 [medium]

  - CVE-2026-123871 [medium]

  - CVE-2026-56847 [medium]

  - CVE-2026-56850 [medium]

  - CVE-2025-23165 [low]

  - CVE-2026-48931 [low]

  - CVE-2026-106073 [low]

  - CVE-2026-123873 [low]

  - CVE-2026-58044 [low]

  - CVE-2026-58039 [low]

  - CVE-2026-48932 [low]

  - CVE-2026-123862 [low]

  - CVE-2026-21715 [low]

  - CVE-2026-21716 [low]

  - CVE-2026-123829 [low]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade node (currently 14.21.3) to a patched release (see per-CVE fixes) — one upgrade clears these 73 known CVE(s).



### [critical] openssh-client 1:7.9p1-10+deb10u2 — 16 known CVEs (dependency)


- **ID:** dabdf4e29aed

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 16 known CVE(s) that trivy/grype report for the dependency openssh-client 1:7.9p1-10+deb10u2: 1 critical, 1 high, 1 medium, 13 informational. Fixed in: 1:7.9p1-10+deb10u3, 1:7.9p1-10+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (16):

  - CVE-2023-38408 [critical]

  - CVE-2021-41617 [high]

  - CVE-2023-51385 [medium]

  - CVE-2023-48795 [informational]

  - CVE-2019-6110 [informational]

  - CVE-2020-15778 [informational]

  - CVE-2007-2768 [informational]

  - CVE-2008-3234 [informational]

  - CVE-2016-20012 [informational]

  - CVE-2018-15919 [informational]

  - CVE-2020-14145 [informational]

  - CVE-2007-2243 [informational]

  - CVE-2020-12062 [informational]

  - CVE-2019-16905 [informational]

  - CVE-2021-36368 [informational]

  - CVE-2023-51767 [informational]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade openssh-client (currently 1:7.9p1-10+deb10u2) to a patched release (see per-CVE fixes) — one upgrade clears these 16 known CVE(s).



### [critical] openssl 1.1.1n-0+deb10u4 — 10 known CVEs (dependency)


- **ID:** 99460770ed0f

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 10 known CVE(s) that trivy/grype report for the dependency openssl 1.1.1n-0+deb10u4: 1 critical, 1 high, 8 medium. Fixed in: 1.1.1n-0+deb10u5, 1.1.1n-0+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (10):

  - CVE-2024-4741 [critical]

  - CVE-2023-0464 [high]

  - CVE-2023-2650 [medium]

  - CVE-2024-2511 [medium]

  - CVE-2023-3446 [medium]

  - CVE-2023-5678 [medium]

  - CVE-2024-0727 [medium]

  - CVE-2023-3817 [medium]

  - CVE-2023-0466 [medium]

  - CVE-2023-0465 [medium]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade openssl (currently 1.1.1n-0+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 10 known CVE(s).



### [critical] python2.7 2.7.16-2+deb10u1 — 27 known CVEs (dependency)


- **ID:** aa3d1759a27d

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 27 known CVE(s) that trivy/grype report for the dependency python2.7 2.7.16-2+deb10u1: 2 critical, 11 high, 8 medium, 6 informational. Fixed in: 2.7.16-2+deb10u2, 2.7.16-2+deb10u3, 2.7.16-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (27):

  - CVE-2021-3177 [critical]

  - CVE-2022-48565 [critical]

  - CVE-2023-24329 [high]

  - CVE-2021-3737 [high]

  - CVE-2022-0391 [high]

  - CVE-2020-26116 [high]

  - CVE-2020-10735 [high]

  - CVE-2022-45061 [high]

  - CVE-2015-20107 [high]

  - CVE-2019-20907 [high]

  - CVE-2022-48560 [high]

  - CVE-2024-4032 [high]

  - CVE-2024-0397 [high]

  - CVE-2021-23336 [medium]

  - CVE-2020-8492 [medium]

  - CVE-2021-3733 [medium]

  - CVE-2021-4189 [medium]

  - CVE-2023-27043 [medium]

  - CVE-2022-48566 [medium]

  - CVE-2023-40217 [medium]

  - CVE-2024-0450 [medium]

  - CVE-2020-27619 [informational]

  - CVE-2019-9674 [informational]

  - CVE-2017-17522 [informational]

  - CVE-2019-18348 [informational]

  - CVE-2013-7040 [informational]

  - CVE-2021-28861 [informational]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade python2.7 (currently 2.7.16-2+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 27 known CVE(s).



### [critical] python2.7-minimal 2.7.16-2+deb10u1 — 27 known CVEs (dependency)


- **ID:** 44c052858de1

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 27 known CVE(s) that trivy/grype report for the dependency python2.7-minimal 2.7.16-2+deb10u1: 2 critical, 11 high, 8 medium, 6 informational. Fixed in: 2.7.16-2+deb10u2, 2.7.16-2+deb10u3, 2.7.16-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (27):

  - CVE-2021-3177 [critical]

  - CVE-2022-48565 [critical]

  - CVE-2023-24329 [high]

  - CVE-2021-3737 [high]

  - CVE-2022-0391 [high]

  - CVE-2020-26116 [high]

  - CVE-2020-10735 [high]

  - CVE-2022-45061 [high]

  - CVE-2015-20107 [high]

  - CVE-2019-20907 [high]

  - CVE-2022-48560 [high]

  - CVE-2024-4032 [high]

  - CVE-2024-0397 [high]

  - CVE-2021-23336 [medium]

  - CVE-2020-8492 [medium]

  - CVE-2021-3733 [medium]

  - CVE-2021-4189 [medium]

  - CVE-2023-27043 [medium]

  - CVE-2022-48566 [medium]

  - CVE-2023-40217 [medium]

  - CVE-2024-0450 [medium]

  - CVE-2020-27619 [informational]

  - CVE-2019-9674 [informational]

  - CVE-2017-17522 [informational]

  - CVE-2019-18348 [informational]

  - CVE-2013-7040 [informational]

  - CVE-2021-28861 [informational]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade python2.7-minimal (currently 2.7.16-2+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 27 known CVE(s).



### [critical] python3.7 3.7.3-2+deb10u4 — 25 known CVEs (dependency)


- **ID:** 43f3fa471b15

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 25 known CVE(s) that trivy/grype report for the dependency python3.7 3.7.3-2+deb10u4: 1 critical, 9 high, 7 medium, 8 informational. Fixed in: 3.7.3-2+deb10u5, 3.7.3-2+deb10u6, 3.7.3-2+deb10u7. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (25):

  - CVE-2022-48565 [critical]

  - CVE-2023-24329 [high]

  - CVE-2021-3737 [high]

  - CVE-2022-0391 [high]

  - CVE-2020-10735 [high]

  - CVE-2022-45061 [high]

  - CVE-2015-20107 [high]

  - CVE-2022-48560 [high]

  - CVE-2024-4032 [high]

  - CVE-2024-0397 [high]

  - CVE-2021-23336 [medium]

  - CVE-2021-3733 [medium]

  - CVE-2021-4189 [medium]

  - CVE-2023-27043 [medium]

  - CVE-2022-48566 [medium]

  - CVE-2023-40217 [medium]

  - CVE-2024-0450 [medium]

  - CVE-2020-27619 [informational]

  - CVE-2019-9674 [informational]

  - CVE-2017-17522 [informational]

  - CVE-2019-18348 [informational]

  - CVE-2021-28861 [informational]

  - CVE-2021-3426 [informational]

  - CVE-2022-48564 [informational]

  - CVE-2023-6597 [informational]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade python3.7 (currently 3.7.3-2+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 25 known CVE(s).



### [critical] python3.7-minimal 3.7.3-2+deb10u4 — 25 known CVEs (dependency)


- **ID:** 81441b508764

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 25 known CVE(s) that trivy/grype report for the dependency python3.7-minimal 3.7.3-2+deb10u4: 1 critical, 9 high, 7 medium, 8 informational. Fixed in: 3.7.3-2+deb10u5, 3.7.3-2+deb10u6, 3.7.3-2+deb10u7. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (25):

  - CVE-2022-48565 [critical]

  - CVE-2023-24329 [high]

  - CVE-2021-3737 [high]

  - CVE-2022-0391 [high]

  - CVE-2020-10735 [high]

  - CVE-2022-45061 [high]

  - CVE-2015-20107 [high]

  - CVE-2022-48560 [high]

  - CVE-2024-4032 [high]

  - CVE-2024-0397 [high]

  - CVE-2021-23336 [medium]

  - CVE-2021-3733 [medium]

  - CVE-2021-4189 [medium]

  - CVE-2023-27043 [medium]

  - CVE-2022-48566 [medium]

  - CVE-2023-40217 [medium]

  - CVE-2024-0450 [medium]

  - CVE-2020-27619 [informational]

  - CVE-2019-9674 [informational]

  - CVE-2017-17522 [informational]

  - CVE-2019-18348 [informational]

  - CVE-2021-28861 [informational]

  - CVE-2021-3426 [informational]

  - CVE-2022-48564 [informational]

  - CVE-2023-6597 [informational]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade python3.7-minimal (currently 3.7.3-2+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 25 known CVE(s).



### [critical] tar 4.4.19 — 26 known CVEs (dependency)


- **ID:** 43c9165d5f68

- **Severity:** critical

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 26 known CVE(s) that trivy/grype report for the dependency tar 4.4.19: 1 critical, 21 high, 4 medium. Fixed in: 8.0.0, 8.0.2, 6.2.1, 7.5.19, 7.5.3, 7.5.7 (+8 more). This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (26):

  - GHSA-23hp-3jrh-7fpw [critical]

  - GHSA-mpg7-vg3p-wc3m [high]

  - GHSA-gvrf-jx37-rjv5 [high]

  - GHSA-hqgx-p3r3-2cfg [high]

  - GHSA-mhqm-9wj8-w7r4 [high]

  - GHSA-7c32-79xj-j3jp [high]

  - GHSA-5qxq-cgm8-6j7r [high]

  - GHSA-343g-5v7x-x325 [high]

  - GHSA-xm6h-2993-3ch9 [high]

  - GHSA-9239-v992-p74f [high]

  - GHSA-wpwg-r92p-fjjh [high]

  - GHSA-qv2w-fc3h-pm27 [high]

  - GHSA-8qq5-rm4j-mr97 [high]

  - GHSA-34x7-hfp2-rc4v [high]

  - GHSA-9hmx-4f52-v64x [high]

  - GHSA-qffp-2rhf-9h96 [high]

  - GHSA-8x88-c5mf-7j5w [high]

  - GHSA-r292-9mhp-454m [high]

  - GHSA-ffhw-4r4q-5cwv [high]

  - GHSA-83g3-92jg-28cx [high]

  - GHSA-9ppj-qmqm-q256 [high]

  - GHSA-r6q2-hw4h-h46w [high]

  - GHSA-f5x3-32g6-xq36 [medium]

  - GHSA-w8wr-v893-vjvp [medium]

  - GHSA-gvwx-54wh-qm9j [medium]

  - GHSA-vmf3-w455-68vh [medium]

- **Impact:** A critical-severity issue that could allow full compromise of the affected system or data if exploited.

- **Remediation:** Upgrade tar (currently 4.4.19) to a patched release (see per-CVE fixes) — one upgrade clears these 26 known CVE(s).



### [high] CVE-2019-12290 in libidn2-0


- **ID:** 17b6a611160d

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libidn2-0 2.0.5-1+deb10u1

- **Description:** GNU libidn2 before 2.2.0 fails to perform the roundtrip checks specified in RFC3490 Section 4.2 when converting A-labels to U-labels. This makes it possible in some circumstances for one domain to impersonate another. By creating a malicious domain that matches a target domain except for the inclusion of certain punycoded Unicode characters (that would be discarded when converted first to a Unicode label and then back to an ASCII label), arbitrary domains can be impersonated.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [CVE-2019-12290](https://nvd.nist.gov/vuln/detail/CVE-2019-12290)



### [high] CVE-2019-12290 in libidn2-dev


- **ID:** 45d72073d43d

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libidn2-dev 2.0.5-1+deb10u1

- **Description:** GNU libidn2 before 2.2.0 fails to perform the roundtrip checks specified in RFC3490 Section 4.2 when converting A-labels to U-labels. This makes it possible in some circumstances for one domain to impersonate another. By creating a malicious domain that matches a target domain except for the inclusion of certain punycoded Unicode characters (that would be discarded when converted first to a Unicode label and then back to an ASCII label), arbitrary domains can be impersonated.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [CVE-2019-12290](https://nvd.nist.gov/vuln/detail/CVE-2019-12290)



### [high] CVE-2022-1304 in comerr-dev


- **ID:** 9b1060ed677e

- **Severity:** high — **CVSS:** 7.8 CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** comerr-dev 2.1-1.44.5-1+deb10u3

- **Description:** An out-of-bounds read/write vulnerability was found in e2fsprogs 1.46.5. This issue leads to a segmentation fault and possibly arbitrary code execution via a specially crafted filesystem.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-125](https://cwe.mitre.org/data/definitions/125.html), [CVE-2022-1304](https://nvd.nist.gov/vuln/detail/CVE-2022-1304)



### [high] CVE-2022-1304 in e2fsprogs


- **ID:** 89e8749ffa9c

- **Severity:** high — **CVSS:** 7.8 CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** e2fsprogs 1.44.5-1+deb10u3

- **Description:** An out-of-bounds read/write vulnerability was found in e2fsprogs 1.46.5. This issue leads to a segmentation fault and possibly arbitrary code execution via a specially crafted filesystem.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-125](https://cwe.mitre.org/data/definitions/125.html), [CVE-2022-1304](https://nvd.nist.gov/vuln/detail/CVE-2022-1304)



### [high] CVE-2022-1304 in libcom-err2


- **ID:** 624bb3a03a7a

- **Severity:** high — **CVSS:** 7.8 CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libcom-err2 1.44.5-1+deb10u3

- **Description:** An out-of-bounds read/write vulnerability was found in e2fsprogs 1.46.5. This issue leads to a segmentation fault and possibly arbitrary code execution via a specially crafted filesystem.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-125](https://cwe.mitre.org/data/definitions/125.html), [CVE-2022-1304](https://nvd.nist.gov/vuln/detail/CVE-2022-1304)



### [high] CVE-2022-1304 in libext2fs2


- **ID:** 938296fdd6a5

- **Severity:** high — **CVSS:** 7.8 CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libext2fs2 1.44.5-1+deb10u3

- **Description:** An out-of-bounds read/write vulnerability was found in e2fsprogs 1.46.5. This issue leads to a segmentation fault and possibly arbitrary code execution via a specially crafted filesystem.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-125](https://cwe.mitre.org/data/definitions/125.html), [CVE-2022-1304](https://nvd.nist.gov/vuln/detail/CVE-2022-1304)



### [high] CVE-2022-1304 in libss2


- **ID:** b113e2f40e92

- **Severity:** high — **CVSS:** 7.8 CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libss2 1.44.5-1+deb10u3

- **Description:** An out-of-bounds read/write vulnerability was found in e2fsprogs 1.46.5. This issue leads to a segmentation fault and possibly arbitrary code execution via a specially crafted filesystem.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-125](https://cwe.mitre.org/data/definitions/125.html), [CVE-2022-1304](https://nvd.nist.gov/vuln/detail/CVE-2022-1304)



### [high] CVE-2022-48622 in gir1.2-gdkpixbuf-2.0


- **ID:** 09b8b960e83c

- **Severity:** high — **CVSS:** 7.8 CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gir1.2-gdkpixbuf-2.0 2.38.1+dfsg-1

- **Description:** In GNOME GdkPixbuf (aka gdk-pixbuf) through 2.42.10, the ANI (Windows animated cursor) decoder encounters heap memory corruption (in ani_load_chunk in io-ani.c) when parsing chunks in a crafted .ani file. A crafted file could allow an attacker to overwrite heap metadata, leading to a denial of service or code execution attack. This occurs in gdk_pixbuf_set_option() in gdk-pixbuf.c.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-48622](https://nvd.nist.gov/vuln/detail/CVE-2022-48622)



### [high] CVE-2022-48622 in libgdk-pixbuf2.0-0


- **ID:** c58517db7ada

- **Severity:** high — **CVSS:** 7.8 CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libgdk-pixbuf2.0-0 2.38.1+dfsg-1

- **Description:** In GNOME GdkPixbuf (aka gdk-pixbuf) through 2.42.10, the ANI (Windows animated cursor) decoder encounters heap memory corruption (in ani_load_chunk in io-ani.c) when parsing chunks in a crafted .ani file. A crafted file could allow an attacker to overwrite heap metadata, leading to a denial of service or code execution attack. This occurs in gdk_pixbuf_set_option() in gdk-pixbuf.c.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-48622](https://nvd.nist.gov/vuln/detail/CVE-2022-48622)



### [high] CVE-2022-48622 in libgdk-pixbuf2.0-bin


- **ID:** 1dc9729554f8

- **Severity:** high — **CVSS:** 7.8 CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libgdk-pixbuf2.0-bin 2.38.1+dfsg-1

- **Description:** In GNOME GdkPixbuf (aka gdk-pixbuf) through 2.42.10, the ANI (Windows animated cursor) decoder encounters heap memory corruption (in ani_load_chunk in io-ani.c) when parsing chunks in a crafted .ani file. A crafted file could allow an attacker to overwrite heap metadata, leading to a denial of service or code execution attack. This occurs in gdk_pixbuf_set_option() in gdk-pixbuf.c.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-48622](https://nvd.nist.gov/vuln/detail/CVE-2022-48622)



### [high] CVE-2022-48622 in libgdk-pixbuf2.0-common


- **ID:** cbf0b0a321c6

- **Severity:** high — **CVSS:** 7.8 CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libgdk-pixbuf2.0-common 2.38.1+dfsg-1

- **Description:** In GNOME GdkPixbuf (aka gdk-pixbuf) through 2.42.10, the ANI (Windows animated cursor) decoder encounters heap memory corruption (in ani_load_chunk in io-ani.c) when parsing chunks in a crafted .ani file. A crafted file could allow an attacker to overwrite heap metadata, leading to a denial of service or code execution attack. This occurs in gdk_pixbuf_set_option() in gdk-pixbuf.c.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-48622](https://nvd.nist.gov/vuln/detail/CVE-2022-48622)



### [high] CVE-2022-48622 in libgdk-pixbuf2.0-dev


- **ID:** cd3d54584a13

- **Severity:** high — **CVSS:** 7.8 CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libgdk-pixbuf2.0-dev 2.38.1+dfsg-1

- **Description:** In GNOME GdkPixbuf (aka gdk-pixbuf) through 2.42.10, the ANI (Windows animated cursor) decoder encounters heap memory corruption (in ani_load_chunk in io-ani.c) when parsing chunks in a crafted .ani file. A crafted file could allow an attacker to overwrite heap metadata, leading to a denial of service or code execution attack. This occurs in gdk_pixbuf_set_option() in gdk-pixbuf.c.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-48622](https://nvd.nist.gov/vuln/detail/CVE-2022-48622)



### [high] CVE-2023-1999 in libwebp-dev


- **ID:** 8ea462345d48

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libwebp-dev 0.6.1-2+deb10u1

- **Description:** There exists a use after free/double free in libwebp. An attacker can use the ApplyFiltersAndEncode() function and loop through to free best.bw and assign best = trial pointer. The second loop will then return 0 because of an Out of memory error in VP8 encoder, the pointer is still assigned to trial and the AddressSanitizer will attempt a double free.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 0.6.1-2+deb10u2

- **References:** [CWE-416](https://cwe.mitre.org/data/definitions/416.html), [CVE-2023-1999](https://nvd.nist.gov/vuln/detail/CVE-2023-1999)



### [high] CVE-2023-1999 in libwebp6


- **ID:** 4154d0bcc679

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libwebp6 0.6.1-2+deb10u1

- **Description:** There exists a use after free/double free in libwebp. An attacker can use the ApplyFiltersAndEncode() function and loop through to free best.bw and assign best = trial pointer. The second loop will then return 0 because of an Out of memory error in VP8 encoder, the pointer is still assigned to trial and the AddressSanitizer will attempt a double free.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 0.6.1-2+deb10u2

- **References:** [CWE-416](https://cwe.mitre.org/data/definitions/416.html), [CVE-2023-1999](https://nvd.nist.gov/vuln/detail/CVE-2023-1999)



### [high] CVE-2023-1999 in libwebpdemux2


- **ID:** 5bd2db9e7433

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libwebpdemux2 0.6.1-2+deb10u1

- **Description:** There exists a use after free/double free in libwebp. An attacker can use the ApplyFiltersAndEncode() function and loop through to free best.bw and assign best = trial pointer. The second loop will then return 0 because of an Out of memory error in VP8 encoder, the pointer is still assigned to trial and the AddressSanitizer will attempt a double free.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 0.6.1-2+deb10u2

- **References:** [CWE-416](https://cwe.mitre.org/data/definitions/416.html), [CVE-2023-1999](https://nvd.nist.gov/vuln/detail/CVE-2023-1999)



### [high] CVE-2023-1999 in libwebpmux3


- **ID:** 441efcff8445

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libwebpmux3 0.6.1-2+deb10u1

- **Description:** There exists a use after free/double free in libwebp. An attacker can use the ApplyFiltersAndEncode() function and loop through to free best.bw and assign best = trial pointer. The second loop will then return 0 because of an Out of memory error in VP8 encoder, the pointer is still assigned to trial and the AddressSanitizer will attempt a double free.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 0.6.1-2+deb10u2

- **References:** [CWE-416](https://cwe.mitre.org/data/definitions/416.html), [CVE-2023-1999](https://nvd.nist.gov/vuln/detail/CVE-2023-1999)



### [high] CVE-2023-25193 in libharfbuzz0b


- **ID:** c8061dcc4fab

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libharfbuzz0b 2.3.1-1

- **Description:** hb-ot-layout-gsubgpos.hh in HarfBuzz through 6.0.0 allows attackers to trigger O(n^2) growth via consecutive marks during the process of looking back for base glyphs when attaching marks.

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-770](https://cwe.mitre.org/data/definitions/770.html), [CVE-2023-25193](https://nvd.nist.gov/vuln/detail/CVE-2023-25193)



### [high] CVE-2023-4863 in libwebp-dev


- **ID:** f8d357df1011

- **Severity:** high — **CVSS:** 8.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libwebp-dev 0.6.1-2+deb10u1

- **Description:** Heap buffer overflow in libwebp in Google Chrome prior to 116.0.5845.187 and libwebp 1.3.2 allowed a remote attacker to perform an out of bounds memory write via a crafted HTML page. (Chromium security severity: Critical)

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 0.6.1-2+deb10u3

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2023-4863](https://nvd.nist.gov/vuln/detail/CVE-2023-4863)



### [high] CVE-2023-4863 in libwebp6


- **ID:** 24e75063ed6f

- **Severity:** high — **CVSS:** 8.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libwebp6 0.6.1-2+deb10u1

- **Description:** Heap buffer overflow in libwebp in Google Chrome prior to 116.0.5845.187 and libwebp 1.3.2 allowed a remote attacker to perform an out of bounds memory write via a crafted HTML page. (Chromium security severity: Critical)

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 0.6.1-2+deb10u3

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2023-4863](https://nvd.nist.gov/vuln/detail/CVE-2023-4863)



### [high] CVE-2023-4863 in libwebpdemux2


- **ID:** ffc37a07e016

- **Severity:** high — **CVSS:** 8.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libwebpdemux2 0.6.1-2+deb10u1

- **Description:** Heap buffer overflow in libwebp in Google Chrome prior to 116.0.5845.187 and libwebp 1.3.2 allowed a remote attacker to perform an out of bounds memory write via a crafted HTML page. (Chromium security severity: Critical)

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 0.6.1-2+deb10u3

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2023-4863](https://nvd.nist.gov/vuln/detail/CVE-2023-4863)



### [high] CVE-2023-4863 in libwebpmux3


- **ID:** 24ca19fd865f

- **Severity:** high — **CVSS:** 8.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libwebpmux3 0.6.1-2+deb10u1

- **Description:** Heap buffer overflow in libwebp in Google Chrome prior to 116.0.5845.187 and libwebp 1.3.2 allowed a remote attacker to perform an out of bounds memory write via a crafted HTML page. (Chromium security severity: Critical)

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 0.6.1-2+deb10u3

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2023-4863](https://nvd.nist.gov/vuln/detail/CVE-2023-4863)



### [high] GHSA-2p57-rm9w-gvfp in ip


- **ID:** 1b1e99118731

- **Severity:** high — **CVSS:** 8.1 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** ip 1.1.5

- **Description:** ip SSRF improper categorization in isPublic

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.

- **References:** [CWE-918](https://cwe.mitre.org/data/definitions/918.html), [GHSA-2P57-RM9W-GVFP](https://nvd.nist.gov/vuln/detail/GHSA-2P57-RM9W-GVFP)



### [high] GHSA-93q8-gq69-wqmw in ansi-regex


- **ID:** c5b86ace7675

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** ansi-regex 3.0.0

- **Description:** Inefficient Regular Expression Complexity in chalk/ansi-regex

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 3.0.1

- **References:** [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html), [GHSA-93Q8-GQ69-WQMW](https://nvd.nist.gov/vuln/detail/GHSA-93Q8-GQ69-WQMW)



### [high] GHSA-93q8-gq69-wqmw in ansi-regex


- **ID:** 8ed9117ee7f1

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** ansi-regex 4.1.0

- **Description:** Inefficient Regular Expression Complexity in chalk/ansi-regex

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 4.1.1

- **References:** [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html), [GHSA-93Q8-GQ69-WQMW](https://nvd.nist.gov/vuln/detail/GHSA-93Q8-GQ69-WQMW)



### [high] GHSA-c2qf-rxjj-qqgw in semver


- **ID:** b3fa698fe309

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** semver 5.7.1

- **Description:** semver vulnerable to Regular Expression Denial of Service

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 5.7.2

- **References:** [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html), [GHSA-C2QF-RXJJ-QQGW](https://nvd.nist.gov/vuln/detail/GHSA-C2QF-RXJJ-QQGW)



### [high] GHSA-hmw2-7cc7-3qxx in form-data


- **ID:** 728575679dae

- **Severity:** high — **CVSS:** 8.7 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N (v4.0)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** form-data 2.3.3

- **Description:** form-data: CRLF injection in form-data via unescaped multipart field names and filenames

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 2.5.6

- **References:** [CWE-93](https://cwe.mitre.org/data/definitions/93.html), [GHSA-HMW2-7CC7-3QXX](https://nvd.nist.gov/vuln/detail/GHSA-HMW2-7CC7-3QXX)



### [high] GHSA-qr28-fpjm-wq7f in decode-uri-component


- **ID:** 7b1f0515fc03

- **Severity:** high — **CVSS:** 8.2 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N (v4.0)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** decode-uri-component 0.2.2

- **Description:** decode-uri-component vulnerable to denial of service via quadratic replacement of percent-encoded runs

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 0.5.1

- **References:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [GHSA-QR28-FPJM-WQ7F](https://nvd.nist.gov/vuln/detail/GHSA-QR28-FPJM-WQ7F)



### [high] GHSA-rc47-6667-2j5j in http-cache-semantics


- **ID:** 88010f035e57

- **Severity:** high — **CVSS:** 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** http-cache-semantics 3.8.1

- **Description:** http-cache-semantics vulnerable to Regular Expression Denial of Service

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** upgrade to 4.1.1

- **References:** [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html), [GHSA-RC47-6667-2J5J](https://nvd.nist.gov/vuln/detail/GHSA-RC47-6667-2J5J)



### [high] brace-expansion 1.1.11 — 8 known CVEs (dependency)


- **ID:** a527e554e7ea

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 8 known CVE(s) that trivy/grype report for the dependency brace-expansion 1.1.11: 5 high, 2 medium, 1 low. Fixed in: 1.1.17, 1.1.18, 1.1.19, 1.1.20, 1.1.13, 1.1.16 (+2 more). This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (8):

  - GHSA-mh99-v99m-4gvg [high]

  - GHSA-rgw5-rvv9-x895 [high]

  - GHSA-6j4f-fj2g-mc7p [high]

  - GHSA-qhr7-859c-m2p7 [high]

  - GHSA-3jxr-9vmj-r5cp [high]

  - GHSA-f886-m6hf-6m8v [medium]

  - GHSA-q2hr-2g5m-vwhr [medium]

  - GHSA-v6h2-p8h4-qcjw [low]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade brace-expansion (currently 1.1.11) to a patched release (see per-CVE fixes) — one upgrade clears these 8 known CVE(s).



### [high] cpp-8 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 2877ceee0c9f

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency cpp-8 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade cpp-8 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] curl 7.64.0-4+deb10u5 — 15 known CVEs (dependency)


- **ID:** 4d0303678b74

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 15 known CVE(s) that trivy/grype report for the dependency curl 7.64.0-4+deb10u5: 3 high, 5 medium, 2 low, 5 informational. Fixed in: 7.64.0-4+deb10u7, 7.64.0-4+deb10u9, 7.64.0-4+deb10u6, 7.64.0-4+deb10u8. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (15):

  - CVE-2024-2398 [high]

  - CVE-2023-27534 [high]

  - CVE-2023-27533 [high]

  - CVE-2023-46218 [medium]

  - CVE-2023-28321 [medium]

  - CVE-2023-27535 [medium]

  - CVE-2023-27536 [medium]

  - CVE-2023-27538 [medium]

  - CVE-2023-38546 [low]

  - CVE-2023-28322 [low]

  - CVE-2021-22922 [informational]

  - CVE-2023-28320 [informational]

  - CVE-2021-22923 [informational]

  - CVE-2024-2379 [informational]

  - CVE-2020-19909 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade curl (currently 7.64.0-4+deb10u5) to a patched release (see per-CVE fixes) — one upgrade clears these 15 known CVE(s).



### [high] g++-8 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** d1c6d777f0ef

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency g++-8 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade g++-8 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] gcc-8 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** ae3be6c779e8

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency gcc-8 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade gcc-8 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] gcc-8-base 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 8dc0422107ac

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency gcc-8-base 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade gcc-8-base (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] imagemagick 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** feefb7c26bf9

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency imagemagick 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade imagemagick (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] imagemagick-6-common 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** 589aa68fc736

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency imagemagick-6-common 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade imagemagick-6-common (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] imagemagick-6.q16 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** f3270a862f8f

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency imagemagick-6.q16 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade imagemagick-6.q16 (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] krb5-multidev 1.17-3+deb10u5 — 5 known CVEs (dependency)


- **ID:** 670c63dddd42

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency krb5-multidev 1.17-3+deb10u5: 1 high, 3 medium, 1 informational. Fixed in: 1.17-3+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2024-26461 [high]

  - CVE-2023-36054 [medium]

  - CVE-2024-26458 [medium]

  - CVE-2024-26462 [medium]

  - CVE-2018-5709 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade krb5-multidev (currently 1.17-3+deb10u5) to 1.17-3+deb10u6 — one upgrade clears these 5 known CVE(s).



### [high] libasan5 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 79081d3334dc

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libasan5 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libasan5 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libatomic1 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 6fd9f91a8373

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libatomic1 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libatomic1 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libc-bin 2.28-10+deb10u2 — 15 known CVEs (dependency)


- **ID:** 02f47062916b

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 15 known CVE(s) that trivy/grype report for the dependency libc-bin 2.28-10+deb10u2: 5 high, 3 medium, 7 informational. Fixed in: 2.28-10+deb10u3. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (15):

  - CVE-2024-2961 [high]

  - CVE-2024-33599 [high]

  - CVE-2024-33601 [high]

  - CVE-2020-1751 [high]

  - CVE-2024-33602 [high]

  - CVE-2023-4813 [medium]

  - CVE-2023-4806 [medium]

  - CVE-2024-33600 [medium]

  - CVE-2018-20796 [informational]

  - CVE-2019-1010022 [informational]

  - CVE-2019-1010024 [informational]

  - CVE-2019-1010023 [informational]

  - CVE-2010-4756 [informational]

  - CVE-2019-1010025 [informational]

  - CVE-2019-9192 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libc-bin (currently 2.28-10+deb10u2) to 2.28-10+deb10u3 — one upgrade clears these 15 known CVE(s).



### [high] libc-dev-bin 2.28-10+deb10u2 — 15 known CVEs (dependency)


- **ID:** 35f5a512b451

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 15 known CVE(s) that trivy/grype report for the dependency libc-dev-bin 2.28-10+deb10u2: 5 high, 3 medium, 7 informational. Fixed in: 2.28-10+deb10u3. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (15):

  - CVE-2024-2961 [high]

  - CVE-2024-33599 [high]

  - CVE-2024-33601 [high]

  - CVE-2020-1751 [high]

  - CVE-2024-33602 [high]

  - CVE-2023-4813 [medium]

  - CVE-2023-4806 [medium]

  - CVE-2024-33600 [medium]

  - CVE-2018-20796 [informational]

  - CVE-2019-1010022 [informational]

  - CVE-2019-1010024 [informational]

  - CVE-2019-1010023 [informational]

  - CVE-2010-4756 [informational]

  - CVE-2019-1010025 [informational]

  - CVE-2019-9192 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libc-dev-bin (currently 2.28-10+deb10u2) to 2.28-10+deb10u3 — one upgrade clears these 15 known CVE(s).



### [high] libc6 2.28-10+deb10u2 — 15 known CVEs (dependency)


- **ID:** 8c15ffbfe815

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 15 known CVE(s) that trivy/grype report for the dependency libc6 2.28-10+deb10u2: 5 high, 3 medium, 7 informational. Fixed in: 2.28-10+deb10u3. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (15):

  - CVE-2024-2961 [high]

  - CVE-2024-33599 [high]

  - CVE-2024-33601 [high]

  - CVE-2020-1751 [high]

  - CVE-2024-33602 [high]

  - CVE-2023-4813 [medium]

  - CVE-2023-4806 [medium]

  - CVE-2024-33600 [medium]

  - CVE-2018-20796 [informational]

  - CVE-2019-1010022 [informational]

  - CVE-2019-1010024 [informational]

  - CVE-2019-1010023 [informational]

  - CVE-2010-4756 [informational]

  - CVE-2019-1010025 [informational]

  - CVE-2019-9192 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libc6 (currently 2.28-10+deb10u2) to 2.28-10+deb10u3 — one upgrade clears these 15 known CVE(s).



### [high] libc6-dev 2.28-10+deb10u2 — 15 known CVEs (dependency)


- **ID:** 703f558d5bec

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 15 known CVE(s) that trivy/grype report for the dependency libc6-dev 2.28-10+deb10u2: 5 high, 3 medium, 7 informational. Fixed in: 2.28-10+deb10u3. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (15):

  - CVE-2024-2961 [high]

  - CVE-2024-33599 [high]

  - CVE-2024-33601 [high]

  - CVE-2020-1751 [high]

  - CVE-2024-33602 [high]

  - CVE-2023-4813 [medium]

  - CVE-2023-4806 [medium]

  - CVE-2024-33600 [medium]

  - CVE-2018-20796 [informational]

  - CVE-2019-1010022 [informational]

  - CVE-2019-1010024 [informational]

  - CVE-2019-1010023 [informational]

  - CVE-2010-4756 [informational]

  - CVE-2019-1010025 [informational]

  - CVE-2019-9192 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libc6-dev (currently 2.28-10+deb10u2) to 2.28-10+deb10u3 — one upgrade clears these 15 known CVE(s).



### [high] libcc1-0 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 2f99655b28be

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libcc1-0 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libcc1-0 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libcurl3-gnutls 7.64.0-4+deb10u5 — 15 known CVEs (dependency)


- **ID:** 0c1df7452119

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 15 known CVE(s) that trivy/grype report for the dependency libcurl3-gnutls 7.64.0-4+deb10u5: 3 high, 5 medium, 2 low, 5 informational. Fixed in: 7.64.0-4+deb10u7, 7.64.0-4+deb10u9, 7.64.0-4+deb10u6, 7.64.0-4+deb10u8. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (15):

  - CVE-2024-2398 [high]

  - CVE-2023-27534 [high]

  - CVE-2023-27533 [high]

  - CVE-2023-46218 [medium]

  - CVE-2023-28321 [medium]

  - CVE-2023-27535 [medium]

  - CVE-2023-27536 [medium]

  - CVE-2023-27538 [medium]

  - CVE-2023-38546 [low]

  - CVE-2023-28322 [low]

  - CVE-2021-22922 [informational]

  - CVE-2023-28320 [informational]

  - CVE-2021-22923 [informational]

  - CVE-2024-2379 [informational]

  - CVE-2020-19909 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libcurl3-gnutls (currently 7.64.0-4+deb10u5) to a patched release (see per-CVE fixes) — one upgrade clears these 15 known CVE(s).



### [high] libcurl4 7.64.0-4+deb10u5 — 15 known CVEs (dependency)


- **ID:** ec440cac8b23

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 15 known CVE(s) that trivy/grype report for the dependency libcurl4 7.64.0-4+deb10u5: 3 high, 5 medium, 2 low, 5 informational. Fixed in: 7.64.0-4+deb10u7, 7.64.0-4+deb10u9, 7.64.0-4+deb10u6, 7.64.0-4+deb10u8. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (15):

  - CVE-2024-2398 [high]

  - CVE-2023-27534 [high]

  - CVE-2023-27533 [high]

  - CVE-2023-46218 [medium]

  - CVE-2023-28321 [medium]

  - CVE-2023-27535 [medium]

  - CVE-2023-27536 [medium]

  - CVE-2023-27538 [medium]

  - CVE-2023-38546 [low]

  - CVE-2023-28322 [low]

  - CVE-2021-22922 [informational]

  - CVE-2023-28320 [informational]

  - CVE-2021-22923 [informational]

  - CVE-2024-2379 [informational]

  - CVE-2020-19909 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libcurl4 (currently 7.64.0-4+deb10u5) to a patched release (see per-CVE fixes) — one upgrade clears these 15 known CVE(s).



### [high] libcurl4-openssl-dev 7.64.0-4+deb10u5 — 15 known CVEs (dependency)


- **ID:** 43a384f19cae

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 15 known CVE(s) that trivy/grype report for the dependency libcurl4-openssl-dev 7.64.0-4+deb10u5: 3 high, 5 medium, 2 low, 5 informational. Fixed in: 7.64.0-4+deb10u7, 7.64.0-4+deb10u9, 7.64.0-4+deb10u6, 7.64.0-4+deb10u8. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (15):

  - CVE-2024-2398 [high]

  - CVE-2023-27534 [high]

  - CVE-2023-27533 [high]

  - CVE-2023-46218 [medium]

  - CVE-2023-28321 [medium]

  - CVE-2023-27535 [medium]

  - CVE-2023-27536 [medium]

  - CVE-2023-27538 [medium]

  - CVE-2023-38546 [low]

  - CVE-2023-28322 [low]

  - CVE-2021-22922 [informational]

  - CVE-2023-28320 [informational]

  - CVE-2021-22923 [informational]

  - CVE-2024-2379 [informational]

  - CVE-2020-19909 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libcurl4-openssl-dev (currently 7.64.0-4+deb10u5) to a patched release (see per-CVE fixes) — one upgrade clears these 15 known CVE(s).



### [high] libde265-0 1.0.11-0+deb10u4 — 8 known CVEs (dependency)


- **ID:** 0cbfcb06fb1c

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 8 known CVE(s) that trivy/grype report for the dependency libde265-0 1.0.11-0+deb10u4: 5 high, 2 medium, 1 low. Fixed in: 1.0.11-0+deb10u5, 1.0.11-0+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (8):

  - CVE-2023-43887 [high]

  - CVE-2023-49468 [high]

  - CVE-2023-49465 [high]

  - CVE-2023-49467 [high]

  - CVE-2023-27103 [high]

  - CVE-2023-47471 [medium]

  - CVE-2023-27102 [medium]

  - CVE-2023-51792 [low]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libde265-0 (currently 1.0.11-0+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 8 known CVE(s).



### [high] libexpat1 2.2.6-2+deb10u6 — 4 known CVEs (dependency)


- **ID:** 84c5fa1bf892

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libexpat1 2.2.6-2+deb10u6: 1 high, 3 informational. Fixed in: 2.2.6-2+deb10u7. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2023-52425 [high]

  - CVE-2013-0340 [informational]

  - CVE-2024-28757 [informational]

  - CVE-2023-52426 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libexpat1 (currently 2.2.6-2+deb10u6) to 2.2.6-2+deb10u7 — one upgrade clears these 4 known CVE(s).



### [high] libexpat1-dev 2.2.6-2+deb10u6 — 4 known CVEs (dependency)


- **ID:** 62cb07449143

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libexpat1-dev 2.2.6-2+deb10u6: 1 high, 3 informational. Fixed in: 2.2.6-2+deb10u7. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2023-52425 [high]

  - CVE-2013-0340 [informational]

  - CVE-2024-28757 [informational]

  - CVE-2023-52426 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libexpat1-dev (currently 2.2.6-2+deb10u6) to 2.2.6-2+deb10u7 — one upgrade clears these 4 known CVE(s).



### [high] libgcc-8-dev 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 1df38bc860d9

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libgcc-8-dev 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libgcc-8-dev (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libgcc1 1:8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 79dbd4c1e57c

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libgcc1 1:8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libgcc1 (currently 1:8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libgcrypt20 1.8.4-5+deb10u1 — 4 known CVEs (dependency)


- **ID:** 11fc9ae70468

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libgcrypt20 1.8.4-5+deb10u1: 1 high, 2 medium, 1 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2021-33560 [high]

  - CVE-2024-2236 [medium]

  - CVE-2019-13627 [medium]

  - CVE-2018-6829 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libgcrypt20 (currently 1.8.4-5+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [high] libglib2.0-0 2.58.3-2+deb10u4 — 6 known CVEs (dependency)


- **ID:** 8a5e501ec1bb

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency libglib2.0-0 2.58.3-2+deb10u4: 1 high, 3 medium, 2 informational. Fixed in: 2.58.3-2+deb10u5, 2.58.3-2+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2023-29499 [high]

  - CVE-2024-34397 [medium]

  - CVE-2023-32665 [medium]

  - CVE-2023-32611 [medium]

  - CVE-2012-0039 [informational]

  - CVE-2020-35457 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libglib2.0-0 (currently 2.58.3-2+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [high] libglib2.0-bin 2.58.3-2+deb10u4 — 6 known CVEs (dependency)


- **ID:** cb0f530a04b3

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency libglib2.0-bin 2.58.3-2+deb10u4: 1 high, 3 medium, 2 informational. Fixed in: 2.58.3-2+deb10u5, 2.58.3-2+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2023-29499 [high]

  - CVE-2024-34397 [medium]

  - CVE-2023-32665 [medium]

  - CVE-2023-32611 [medium]

  - CVE-2012-0039 [informational]

  - CVE-2020-35457 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libglib2.0-bin (currently 2.58.3-2+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [high] libglib2.0-data 2.58.3-2+deb10u4 — 6 known CVEs (dependency)


- **ID:** deea993b6c64

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency libglib2.0-data 2.58.3-2+deb10u4: 1 high, 3 medium, 2 informational. Fixed in: 2.58.3-2+deb10u5, 2.58.3-2+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2023-29499 [high]

  - CVE-2024-34397 [medium]

  - CVE-2023-32665 [medium]

  - CVE-2023-32611 [medium]

  - CVE-2012-0039 [informational]

  - CVE-2020-35457 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libglib2.0-data (currently 2.58.3-2+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [high] libglib2.0-dev 2.58.3-2+deb10u4 — 6 known CVEs (dependency)


- **ID:** 84ba595e0cd7

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency libglib2.0-dev 2.58.3-2+deb10u4: 1 high, 3 medium, 2 informational. Fixed in: 2.58.3-2+deb10u5, 2.58.3-2+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2023-29499 [high]

  - CVE-2024-34397 [medium]

  - CVE-2023-32665 [medium]

  - CVE-2023-32611 [medium]

  - CVE-2012-0039 [informational]

  - CVE-2020-35457 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libglib2.0-dev (currently 2.58.3-2+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [high] libglib2.0-dev-bin 2.58.3-2+deb10u4 — 6 known CVEs (dependency)


- **ID:** 908e49103bdb

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency libglib2.0-dev-bin 2.58.3-2+deb10u4: 1 high, 3 medium, 2 informational. Fixed in: 2.58.3-2+deb10u5, 2.58.3-2+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2023-29499 [high]

  - CVE-2024-34397 [medium]

  - CVE-2023-32665 [medium]

  - CVE-2023-32611 [medium]

  - CVE-2012-0039 [informational]

  - CVE-2020-35457 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libglib2.0-dev-bin (currently 2.58.3-2+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [high] libgnutls-dane0 3.6.7-4+deb10u10 — 3 known CVEs (dependency)


- **ID:** bc313b4ad96e

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libgnutls-dane0 3.6.7-4+deb10u10: 1 high, 1 medium, 1 informational. Fixed in: 3.6.7-4+deb10u12, 3.6.7-4+deb10u11. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2024-0553 [high]

  - CVE-2023-5981 [medium]

  - CVE-2011-3389 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libgnutls-dane0 (currently 3.6.7-4+deb10u10) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libgnutls-openssl27 3.6.7-4+deb10u10 — 3 known CVEs (dependency)


- **ID:** 2d419f0a70fd

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libgnutls-openssl27 3.6.7-4+deb10u10: 1 high, 1 medium, 1 informational. Fixed in: 3.6.7-4+deb10u12, 3.6.7-4+deb10u11. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2024-0553 [high]

  - CVE-2023-5981 [medium]

  - CVE-2011-3389 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libgnutls-openssl27 (currently 3.6.7-4+deb10u10) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libgnutls28-dev 3.6.7-4+deb10u10 — 3 known CVEs (dependency)


- **ID:** 1d3e40d85681

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libgnutls28-dev 3.6.7-4+deb10u10: 1 high, 1 medium, 1 informational. Fixed in: 3.6.7-4+deb10u12, 3.6.7-4+deb10u11. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2024-0553 [high]

  - CVE-2023-5981 [medium]

  - CVE-2011-3389 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libgnutls28-dev (currently 3.6.7-4+deb10u10) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libgnutls30 3.6.7-4+deb10u10 — 3 known CVEs (dependency)


- **ID:** 0470970ab70d

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libgnutls30 3.6.7-4+deb10u10: 1 high, 1 medium, 1 informational. Fixed in: 3.6.7-4+deb10u12, 3.6.7-4+deb10u11. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2024-0553 [high]

  - CVE-2023-5981 [medium]

  - CVE-2011-3389 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libgnutls30 (currently 3.6.7-4+deb10u10) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libgnutlsxx28 3.6.7-4+deb10u10 — 3 known CVEs (dependency)


- **ID:** 14c17687dfdb

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libgnutlsxx28 3.6.7-4+deb10u10: 1 high, 1 medium, 1 informational. Fixed in: 3.6.7-4+deb10u12, 3.6.7-4+deb10u11. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2024-0553 [high]

  - CVE-2023-5981 [medium]

  - CVE-2011-3389 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libgnutlsxx28 (currently 3.6.7-4+deb10u10) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libgomp1 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 9f75af04aaac

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libgomp1 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libgomp1 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libgssapi-krb5-2 1.17-3+deb10u5 — 5 known CVEs (dependency)


- **ID:** 8760c9e05f23

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libgssapi-krb5-2 1.17-3+deb10u5: 1 high, 3 medium, 1 informational. Fixed in: 1.17-3+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2024-26461 [high]

  - CVE-2023-36054 [medium]

  - CVE-2024-26458 [medium]

  - CVE-2024-26462 [medium]

  - CVE-2018-5709 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libgssapi-krb5-2 (currently 1.17-3+deb10u5) to 1.17-3+deb10u6 — one upgrade clears these 5 known CVE(s).



### [high] libgssrpc4 1.17-3+deb10u5 — 5 known CVEs (dependency)


- **ID:** 7e7fb6019c44

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libgssrpc4 1.17-3+deb10u5: 1 high, 3 medium, 1 informational. Fixed in: 1.17-3+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2024-26461 [high]

  - CVE-2023-36054 [medium]

  - CVE-2024-26458 [medium]

  - CVE-2024-26462 [medium]

  - CVE-2018-5709 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libgssrpc4 (currently 1.17-3+deb10u5) to 1.17-3+deb10u6 — one upgrade clears these 5 known CVE(s).



### [high] libheif1 1.3.2-2~deb10u1 — 6 known CVEs (dependency)


- **ID:** 6c575ae9f77d

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency libheif1 1.3.2-2~deb10u1: 4 high, 1 medium, 1 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2020-19498 [high]

  - CVE-2020-19499 [high]

  - CVE-2020-23109 [high]

  - CVE-2023-0996 [high]

  - CVE-2023-29659 [medium]

  - CVE-2024-25269 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libheif1 (currently 1.3.2-2~deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [high] libitm1 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 9b45f1f53cfb

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libitm1 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libitm1 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libk5crypto3 1.17-3+deb10u5 — 5 known CVEs (dependency)


- **ID:** 1929c847c3b0

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libk5crypto3 1.17-3+deb10u5: 1 high, 3 medium, 1 informational. Fixed in: 1.17-3+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2024-26461 [high]

  - CVE-2023-36054 [medium]

  - CVE-2024-26458 [medium]

  - CVE-2024-26462 [medium]

  - CVE-2018-5709 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libk5crypto3 (currently 1.17-3+deb10u5) to 1.17-3+deb10u6 — one upgrade clears these 5 known CVE(s).



### [high] libkadm5clnt-mit11 1.17-3+deb10u5 — 5 known CVEs (dependency)


- **ID:** fd17f2ec6968

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libkadm5clnt-mit11 1.17-3+deb10u5: 1 high, 3 medium, 1 informational. Fixed in: 1.17-3+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2024-26461 [high]

  - CVE-2023-36054 [medium]

  - CVE-2024-26458 [medium]

  - CVE-2024-26462 [medium]

  - CVE-2018-5709 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libkadm5clnt-mit11 (currently 1.17-3+deb10u5) to 1.17-3+deb10u6 — one upgrade clears these 5 known CVE(s).



### [high] libkadm5srv-mit11 1.17-3+deb10u5 — 5 known CVEs (dependency)


- **ID:** bcc07e5a0e03

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libkadm5srv-mit11 1.17-3+deb10u5: 1 high, 3 medium, 1 informational. Fixed in: 1.17-3+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2024-26461 [high]

  - CVE-2023-36054 [medium]

  - CVE-2024-26458 [medium]

  - CVE-2024-26462 [medium]

  - CVE-2018-5709 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libkadm5srv-mit11 (currently 1.17-3+deb10u5) to 1.17-3+deb10u6 — one upgrade clears these 5 known CVE(s).



### [high] libkdb5-9 1.17-3+deb10u5 — 5 known CVEs (dependency)


- **ID:** 4f0a53bc9483

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libkdb5-9 1.17-3+deb10u5: 1 high, 3 medium, 1 informational. Fixed in: 1.17-3+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2024-26461 [high]

  - CVE-2023-36054 [medium]

  - CVE-2024-26458 [medium]

  - CVE-2024-26462 [medium]

  - CVE-2018-5709 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libkdb5-9 (currently 1.17-3+deb10u5) to 1.17-3+deb10u6 — one upgrade clears these 5 known CVE(s).



### [high] libkrb5-3 1.17-3+deb10u5 — 5 known CVEs (dependency)


- **ID:** 229d4ff23b25

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libkrb5-3 1.17-3+deb10u5: 1 high, 3 medium, 1 informational. Fixed in: 1.17-3+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2024-26461 [high]

  - CVE-2023-36054 [medium]

  - CVE-2024-26458 [medium]

  - CVE-2024-26462 [medium]

  - CVE-2018-5709 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libkrb5-3 (currently 1.17-3+deb10u5) to 1.17-3+deb10u6 — one upgrade clears these 5 known CVE(s).



### [high] libkrb5-dev 1.17-3+deb10u5 — 5 known CVEs (dependency)


- **ID:** cd12a02c1e4b

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libkrb5-dev 1.17-3+deb10u5: 1 high, 3 medium, 1 informational. Fixed in: 1.17-3+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2024-26461 [high]

  - CVE-2023-36054 [medium]

  - CVE-2024-26458 [medium]

  - CVE-2024-26462 [medium]

  - CVE-2018-5709 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libkrb5-dev (currently 1.17-3+deb10u5) to 1.17-3+deb10u6 — one upgrade clears these 5 known CVE(s).



### [high] libkrb5support0 1.17-3+deb10u5 — 5 known CVEs (dependency)


- **ID:** c0191bb6522c

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libkrb5support0 1.17-3+deb10u5: 1 high, 3 medium, 1 informational. Fixed in: 1.17-3+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2024-26461 [high]

  - CVE-2023-36054 [medium]

  - CVE-2024-26458 [medium]

  - CVE-2024-26462 [medium]

  - CVE-2018-5709 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libkrb5support0 (currently 1.17-3+deb10u5) to 1.17-3+deb10u6 — one upgrade clears these 5 known CVE(s).



### [high] libldap-2.4-2 2.4.47+dfsg-3+deb10u7 — 5 known CVEs (dependency)


- **ID:** a030bdf1b485

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libldap-2.4-2 2.4.47+dfsg-3+deb10u7: 1 high, 4 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2023-2953 [high]

  - CVE-2017-17740 [informational]

  - CVE-2015-3276 [informational]

  - CVE-2020-15719 [informational]

  - CVE-2017-14159 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libldap-2.4-2 (currently 2.4.47+dfsg-3+deb10u7) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [high] libldap-common 2.4.47+dfsg-3+deb10u7 — 5 known CVEs (dependency)


- **ID:** 79b4f1abff8d

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libldap-common 2.4.47+dfsg-3+deb10u7: 1 high, 4 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2023-2953 [high]

  - CVE-2017-17740 [informational]

  - CVE-2015-3276 [informational]

  - CVE-2020-15719 [informational]

  - CVE-2017-14159 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libldap-common (currently 2.4.47+dfsg-3+deb10u7) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [high] liblsan0 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 8160c416da70

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency liblsan0 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade liblsan0 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libmagickcore-6-arch-config 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** 58264e82a3b6

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency libmagickcore-6-arch-config 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libmagickcore-6-arch-config (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] libmagickcore-6-headers 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** f6164879f4e0

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency libmagickcore-6-headers 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libmagickcore-6-headers (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] libmagickcore-6.q16-6 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** 360dd2fce628

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency libmagickcore-6.q16-6 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libmagickcore-6.q16-6 (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] libmagickcore-6.q16-6-extra 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** 1782a8dfc6c3

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency libmagickcore-6.q16-6-extra 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libmagickcore-6.q16-6-extra (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] libmagickcore-6.q16-dev 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** 2d7041e43d42

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency libmagickcore-6.q16-dev 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libmagickcore-6.q16-dev (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] libmagickcore-dev 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** dacd8417d940

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency libmagickcore-dev 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libmagickcore-dev (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] libmagickwand-6-headers 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** e32ad9e54235

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency libmagickwand-6-headers 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libmagickwand-6-headers (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] libmagickwand-6.q16-6 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** dad2b30a43da

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency libmagickwand-6.q16-6 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libmagickwand-6.q16-6 (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] libmagickwand-6.q16-dev 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** 0bb716df7d53

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency libmagickwand-6.q16-dev 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libmagickwand-6.q16-dev (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] libmagickwand-dev 8:6.9.10.23+dfsg-2.1+deb10u4 — 34 known CVEs (dependency)


- **ID:** 2581d974599c

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 34 known CVE(s) that trivy/grype report for the dependency libmagickwand-dev 8:6.9.10.23+dfsg-2.1+deb10u4: 10 high, 10 medium, 1 low, 13 informational. Fixed in: 8:6.9.10.23+dfsg-2.1+deb10u5, 8:6.9.10.23+dfsg-2.1+deb10u7, 8:6.9.10.23+dfsg-2.1+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (34):

  - CVE-2021-20312 [high]

  - CVE-2021-20309 [high]

  - CVE-2021-20313 [high]

  - CVE-2022-28463 [high]

  - CVE-2022-32546 [high]

  - CVE-2022-32545 [high]

  - CVE-2022-32547 [high]

  - CVE-2022-48541 [high]

  - CVE-2020-27752 [high]

  - CVE-2021-40211 [high]

  - CVE-2021-20246 [medium]

  - CVE-2021-20244 [medium]

  - CVE-2021-20245 [medium]

  - CVE-2021-20241 [medium]

  - CVE-2021-20243 [medium]

  - CVE-2021-20176 [medium]

  - CVE-2023-1289 [medium]

  - CVE-2020-25664 [medium]

  - CVE-2023-34151 [medium]

  - CVE-2023-5341 [medium]

  - CVE-2021-39212 [low]

  - CVE-2023-34152 [informational]

  - CVE-2018-15607 [informational]

  - CVE-2019-16709 [informational]

  - CVE-2019-13310 [informational]

  - CVE-2008-3134 [informational]

  - CVE-2017-11754 [informational]

  - CVE-2016-8678 [informational]

  - CVE-2017-11755 [informational]

  - CVE-2017-7275 [informational]

  - CVE-2021-20311 [informational]

  - CVE-2020-27753 [informational]

  - CVE-2020-27755 [informational]

  - CVE-2005-0406 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libmagickwand-dev (currently 8:6.9.10.23+dfsg-2.1+deb10u4) to a patched release (see per-CVE fixes) — one upgrade clears these 34 known CVE(s).



### [high] libmpx2 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 7978f0d1b2a2

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libmpx2 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libmpx2 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libncurses-dev 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency)


- **ID:** 2597a4269cda

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libncurses-dev 6.1+20181013-2+deb10u3: 2 high, 2 medium, 1 informational. Fixed in: 6.1+20181013-2+deb10u5, 6.1+20181013-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2021-39537 [high]

  - CVE-2023-29491 [high]

  - CVE-2020-19189 [medium]

  - CVE-2023-50495 [medium]

  - CVE-2023-45918 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libncurses-dev (currently 6.1+20181013-2+deb10u3) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [high] libncurses5-dev 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency)


- **ID:** 0e2d19db48b3

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libncurses5-dev 6.1+20181013-2+deb10u3: 2 high, 2 medium, 1 informational. Fixed in: 6.1+20181013-2+deb10u5, 6.1+20181013-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2021-39537 [high]

  - CVE-2023-29491 [high]

  - CVE-2020-19189 [medium]

  - CVE-2023-50495 [medium]

  - CVE-2023-45918 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libncurses5-dev (currently 6.1+20181013-2+deb10u3) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [high] libncurses6 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency)


- **ID:** 69ae21b63b9c

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libncurses6 6.1+20181013-2+deb10u3: 2 high, 2 medium, 1 informational. Fixed in: 6.1+20181013-2+deb10u5, 6.1+20181013-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2021-39537 [high]

  - CVE-2023-29491 [high]

  - CVE-2020-19189 [medium]

  - CVE-2023-50495 [medium]

  - CVE-2023-45918 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libncurses6 (currently 6.1+20181013-2+deb10u3) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [high] libncursesw5-dev 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency)


- **ID:** fc49cbfa7763

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libncursesw5-dev 6.1+20181013-2+deb10u3: 2 high, 2 medium, 1 informational. Fixed in: 6.1+20181013-2+deb10u5, 6.1+20181013-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2021-39537 [high]

  - CVE-2023-29491 [high]

  - CVE-2020-19189 [medium]

  - CVE-2023-50495 [medium]

  - CVE-2023-45918 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libncursesw5-dev (currently 6.1+20181013-2+deb10u3) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [high] libncursesw6 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency)


- **ID:** 0d5d038007d7

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libncursesw6 6.1+20181013-2+deb10u3: 2 high, 2 medium, 1 informational. Fixed in: 6.1+20181013-2+deb10u5, 6.1+20181013-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2021-39537 [high]

  - CVE-2023-29491 [high]

  - CVE-2020-19189 [medium]

  - CVE-2023-50495 [medium]

  - CVE-2023-45918 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libncursesw6 (currently 6.1+20181013-2+deb10u3) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [high] libnghttp2-14 1.36.0-2+deb10u1 — 3 known CVEs (dependency)


- **ID:** adc9f8939f4f

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libnghttp2-14 1.36.0-2+deb10u1: 2 high, 1 medium. Fixed in: 1.36.0-2+deb10u2, 1.36.0-2+deb10u3. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2023-44487 [high]

  - CVE-2020-11080 [high]

  - CVE-2024-28182 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libnghttp2-14 (currently 1.36.0-2+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libopenjp2-7 2.3.0-2+deb10u2 — 21 known CVEs (dependency)


- **ID:** 3112b10f8e51

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 21 known CVE(s) that trivy/grype report for the dependency libopenjp2-7 2.3.0-2+deb10u2: 1 high, 3 medium, 1 low, 16 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (21):

  - CVE-2021-3575 [high]

  - CVE-2019-12973 [medium]

  - CVE-2021-29338 [medium]

  - CVE-2022-1122 [medium]

  - CVE-2019-6988 [low]

  - CVE-2017-17479 [informational]

  - CVE-2016-10506 [informational]

  - CVE-2016-9114 [informational]

  - CVE-2016-9113 [informational]

  - CVE-2018-16376 [informational]

  - CVE-2016-9117 [informational]

  - CVE-2016-10505 [informational]

  - CVE-2016-9116 [informational]

  - CVE-2018-16375 [informational]

  - CVE-2018-20845 [informational]

  - CVE-2018-20846 [informational]

  - CVE-2016-9115 [informational]

  - CVE-2016-9580 [informational]

  - CVE-2016-9581 [informational]

  - CVE-2018-5727 [informational]

  - CVE-2018-7648 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libopenjp2-7 (currently 2.3.0-2+deb10u2) to a patched release (see per-CVE fixes) — one upgrade clears these 21 known CVE(s).



### [high] libopenjp2-7-dev 2.3.0-2+deb10u2 — 21 known CVEs (dependency)


- **ID:** db78cf76b99c

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 21 known CVE(s) that trivy/grype report for the dependency libopenjp2-7-dev 2.3.0-2+deb10u2: 1 high, 3 medium, 1 low, 16 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (21):

  - CVE-2021-3575 [high]

  - CVE-2019-12973 [medium]

  - CVE-2021-29338 [medium]

  - CVE-2022-1122 [medium]

  - CVE-2019-6988 [low]

  - CVE-2017-17479 [informational]

  - CVE-2016-10506 [informational]

  - CVE-2016-9114 [informational]

  - CVE-2016-9113 [informational]

  - CVE-2018-16376 [informational]

  - CVE-2016-9117 [informational]

  - CVE-2016-10505 [informational]

  - CVE-2016-9116 [informational]

  - CVE-2018-16375 [informational]

  - CVE-2018-20845 [informational]

  - CVE-2018-20846 [informational]

  - CVE-2016-9115 [informational]

  - CVE-2016-9580 [informational]

  - CVE-2016-9581 [informational]

  - CVE-2018-5727 [informational]

  - CVE-2018-7648 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libopenjp2-7-dev (currently 2.3.0-2+deb10u2) to a patched release (see per-CVE fixes) — one upgrade clears these 21 known CVE(s).



### [high] libperl5.28 5.28.1-6+deb10u1 — 4 known CVEs (dependency)


- **ID:** 6c726729edf9

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libperl5.28 5.28.1-6+deb10u1: 2 high, 2 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2023-31484 [high]

  - CVE-2020-16156 [high]

  - CVE-2023-31486 [informational]

  - CVE-2011-4116 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libperl5.28 (currently 5.28.1-6+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [high] libpq-dev 11.19-0+deb10u1 — 7 known CVEs (dependency)


- **ID:** f47a47d62e90

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 7 known CVE(s) that trivy/grype report for the dependency libpq-dev 11.19-0+deb10u1: 4 high, 3 medium. Fixed in: 11.22-0+deb10u1, 11.22-0+deb10u2, 11.21-0+deb10u2, 11.20-0+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (7):

  - CVE-2023-5869 [high]

  - CVE-2024-0985 [high]

  - CVE-2023-39417 [high]

  - CVE-2023-2454 [high]

  - CVE-2023-5868 [medium]

  - CVE-2023-5870 [medium]

  - CVE-2023-2455 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libpq-dev (currently 11.19-0+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 7 known CVE(s).



### [high] libpq5 11.19-0+deb10u1 — 7 known CVEs (dependency)


- **ID:** d29d2b74cc3e

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 7 known CVE(s) that trivy/grype report for the dependency libpq5 11.19-0+deb10u1: 4 high, 3 medium. Fixed in: 11.22-0+deb10u1, 11.22-0+deb10u2, 11.21-0+deb10u2, 11.20-0+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (7):

  - CVE-2023-5869 [high]

  - CVE-2024-0985 [high]

  - CVE-2023-39417 [high]

  - CVE-2023-2454 [high]

  - CVE-2023-5868 [medium]

  - CVE-2023-5870 [medium]

  - CVE-2023-2455 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libpq5 (currently 11.19-0+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 7 known CVE(s).



### [high] libquadmath0 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** e3bd96e391bd

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libquadmath0 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libquadmath0 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libsqlite3-0 3.27.2-3+deb10u2 — 11 known CVEs (dependency)


- **ID:** 16f5e618d05b

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 11 known CVE(s) that trivy/grype report for the dependency libsqlite3-0 3.27.2-3+deb10u2: 1 high, 10 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (11):

  - CVE-2023-7104 [high]

  - CVE-2022-35737 [informational]

  - CVE-2019-19603 [informational]

  - CVE-2019-19924 [informational]

  - CVE-2020-11656 [informational]

  - CVE-2021-36690 [informational]

  - CVE-2019-19244 [informational]

  - CVE-2021-31239 [informational]

  - CVE-2021-45346 [informational]

  - CVE-2020-13631 [informational]

  - CVE-2019-19645 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libsqlite3-0 (currently 3.27.2-3+deb10u2) to a patched release (see per-CVE fixes) — one upgrade clears these 11 known CVE(s).



### [high] libsqlite3-dev 3.27.2-3+deb10u2 — 11 known CVEs (dependency)


- **ID:** b1f551e0e95d

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 11 known CVE(s) that trivy/grype report for the dependency libsqlite3-dev 3.27.2-3+deb10u2: 1 high, 10 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (11):

  - CVE-2023-7104 [high]

  - CVE-2022-35737 [informational]

  - CVE-2019-19603 [informational]

  - CVE-2019-19924 [informational]

  - CVE-2020-11656 [informational]

  - CVE-2021-36690 [informational]

  - CVE-2019-19244 [informational]

  - CVE-2021-31239 [informational]

  - CVE-2021-45346 [informational]

  - CVE-2020-13631 [informational]

  - CVE-2019-19645 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libsqlite3-dev (currently 3.27.2-3+deb10u2) to a patched release (see per-CVE fixes) — one upgrade clears these 11 known CVE(s).



### [high] libssh2-1 1.8.0-2.1 — 3 known CVEs (dependency)


- **ID:** 14ab146e5c9a

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libssh2-1 1.8.0-2.1: 3 high. Fixed in: 1.8.0-2.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-13115 [high]

  - CVE-2019-17498 [high]

  - CVE-2020-22218 [high]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libssh2-1 (currently 1.8.0-2.1) to 1.8.0-2.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [high] libstdc++-8-dev 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** b191c2587df3

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libstdc++-8-dev 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libstdc++-8-dev (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libstdc++6 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 672b9881d5a1

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libstdc++6 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libstdc++6 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libsystemd0 241-7~deb10u9 — 14 known CVEs (dependency)


- **ID:** e5e895bf4a26

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 14 known CVE(s) that trivy/grype report for the dependency libsystemd0 241-7~deb10u9: 4 high, 4 medium, 6 informational. Fixed in: 241-7~deb10u10. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (14):

  - CVE-2023-50387 [high]

  - CVE-2023-50868 [high]

  - CVE-2019-3843 [high]

  - CVE-2019-3844 [high]

  - CVE-2021-3997 [medium]

  - CVE-2023-7008 [medium]

  - CVE-2022-4415 [medium]

  - CVE-2022-3821 [medium]

  - CVE-2020-13529 [informational]

  - CVE-2013-4392 [informational]

  - CVE-2019-20386 [informational]

  - CVE-2023-31439 [informational]

  - CVE-2023-31437 [informational]

  - CVE-2023-31438 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libsystemd0 (currently 241-7~deb10u9) to 241-7~deb10u10 — one upgrade clears these 14 known CVE(s).



### [high] libtiff-dev 4.1.0+git191117-2~deb10u7 — 30 known CVEs (dependency)


- **ID:** 92b878646f24

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 30 known CVE(s) that trivy/grype report for the dependency libtiff-dev 4.1.0+git191117-2~deb10u7: 2 high, 11 medium, 17 informational. Fixed in: 4.1.0+git191117-2~deb10u9, 4.1.0+git191117-2~deb10u8. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (30):

  - CVE-2023-52356 [high]

  - CVE-2023-52355 [high]

  - CVE-2023-6277 [medium]

  - CVE-2023-40745 [medium]

  - CVE-2023-41175 [medium]

  - CVE-2023-3618 [medium]

  - CVE-2023-3316 [medium]

  - CVE-2022-40090 [medium]

  - CVE-2023-2908 [medium]

  - CVE-2023-25433 [medium]

  - CVE-2023-26966 [medium]

  - CVE-2023-26965 [medium]

  - CVE-2023-3576 [medium]

  - CVE-2017-16232 [informational]

  - CVE-2017-5563 [informational]

  - CVE-2017-17973 [informational]

  - CVE-2017-9117 [informational]

  - CVE-2022-1210 [informational]

  - CVE-2018-10126 [informational]

  - CVE-2020-35522 [informational]

  - CVE-2022-2521 [informational]

  - CVE-2022-2519 [informational]

  - CVE-2022-2520 [informational]

  - CVE-2020-35521 [informational]

  - CVE-2022-1056 [informational]

  - CVE-2022-2953 [informational]

  - CVE-2023-6228 [informational]

  - CVE-2023-1916 [informational]

  - CVE-2023-3164 [informational]

  - CVE-2023-30775 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libtiff-dev (currently 4.1.0+git191117-2~deb10u7) to a patched release (see per-CVE fixes) — one upgrade clears these 30 known CVE(s).



### [high] libtiff5 4.1.0+git191117-2~deb10u7 — 30 known CVEs (dependency)


- **ID:** 2e204e773dc8

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 30 known CVE(s) that trivy/grype report for the dependency libtiff5 4.1.0+git191117-2~deb10u7: 2 high, 11 medium, 17 informational. Fixed in: 4.1.0+git191117-2~deb10u9, 4.1.0+git191117-2~deb10u8. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (30):

  - CVE-2023-52356 [high]

  - CVE-2023-52355 [high]

  - CVE-2023-6277 [medium]

  - CVE-2023-40745 [medium]

  - CVE-2023-41175 [medium]

  - CVE-2023-3618 [medium]

  - CVE-2023-3316 [medium]

  - CVE-2022-40090 [medium]

  - CVE-2023-2908 [medium]

  - CVE-2023-25433 [medium]

  - CVE-2023-26966 [medium]

  - CVE-2023-26965 [medium]

  - CVE-2023-3576 [medium]

  - CVE-2017-16232 [informational]

  - CVE-2017-5563 [informational]

  - CVE-2017-17973 [informational]

  - CVE-2017-9117 [informational]

  - CVE-2022-1210 [informational]

  - CVE-2018-10126 [informational]

  - CVE-2020-35522 [informational]

  - CVE-2022-2521 [informational]

  - CVE-2022-2519 [informational]

  - CVE-2022-2520 [informational]

  - CVE-2020-35521 [informational]

  - CVE-2022-1056 [informational]

  - CVE-2022-2953 [informational]

  - CVE-2023-6228 [informational]

  - CVE-2023-1916 [informational]

  - CVE-2023-3164 [informational]

  - CVE-2023-30775 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libtiff5 (currently 4.1.0+git191117-2~deb10u7) to a patched release (see per-CVE fixes) — one upgrade clears these 30 known CVE(s).



### [high] libtiffxx5 4.1.0+git191117-2~deb10u7 — 30 known CVEs (dependency)


- **ID:** a9e0a29dc0ba

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 30 known CVE(s) that trivy/grype report for the dependency libtiffxx5 4.1.0+git191117-2~deb10u7: 2 high, 11 medium, 17 informational. Fixed in: 4.1.0+git191117-2~deb10u9, 4.1.0+git191117-2~deb10u8. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (30):

  - CVE-2023-52356 [high]

  - CVE-2023-52355 [high]

  - CVE-2023-6277 [medium]

  - CVE-2023-40745 [medium]

  - CVE-2023-41175 [medium]

  - CVE-2023-3618 [medium]

  - CVE-2023-3316 [medium]

  - CVE-2022-40090 [medium]

  - CVE-2023-2908 [medium]

  - CVE-2023-25433 [medium]

  - CVE-2023-26966 [medium]

  - CVE-2023-26965 [medium]

  - CVE-2023-3576 [medium]

  - CVE-2017-16232 [informational]

  - CVE-2017-5563 [informational]

  - CVE-2017-17973 [informational]

  - CVE-2017-9117 [informational]

  - CVE-2022-1210 [informational]

  - CVE-2018-10126 [informational]

  - CVE-2020-35522 [informational]

  - CVE-2022-2521 [informational]

  - CVE-2022-2519 [informational]

  - CVE-2022-2520 [informational]

  - CVE-2020-35521 [informational]

  - CVE-2022-1056 [informational]

  - CVE-2022-2953 [informational]

  - CVE-2023-6228 [informational]

  - CVE-2023-1916 [informational]

  - CVE-2023-3164 [informational]

  - CVE-2023-30775 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libtiffxx5 (currently 4.1.0+git191117-2~deb10u7) to a patched release (see per-CVE fixes) — one upgrade clears these 30 known CVE(s).



### [high] libtinfo6 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency)


- **ID:** b121cc28439b

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libtinfo6 6.1+20181013-2+deb10u3: 2 high, 2 medium, 1 informational. Fixed in: 6.1+20181013-2+deb10u5, 6.1+20181013-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2021-39537 [high]

  - CVE-2023-29491 [high]

  - CVE-2020-19189 [medium]

  - CVE-2023-50495 [medium]

  - CVE-2023-45918 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libtinfo6 (currently 6.1+20181013-2+deb10u3) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [high] libtsan0 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** 5a3eb14117f8

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libtsan0 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libtsan0 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libubsan1 8.3.0-6 — 3 known CVEs (dependency)


- **ID:** d33a17905a34

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libubsan1 8.3.0-6: 2 high, 1 medium. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2019-15847 [high]

  - CVE-2018-12886 [high]

  - CVE-2023-4039 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libubsan1 (currently 8.3.0-6) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] libudev1 241-7~deb10u9 — 14 known CVEs (dependency)


- **ID:** f160520f16d7

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 14 known CVE(s) that trivy/grype report for the dependency libudev1 241-7~deb10u9: 4 high, 4 medium, 6 informational. Fixed in: 241-7~deb10u10. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (14):

  - CVE-2023-50387 [high]

  - CVE-2023-50868 [high]

  - CVE-2019-3843 [high]

  - CVE-2019-3844 [high]

  - CVE-2021-3997 [medium]

  - CVE-2023-7008 [medium]

  - CVE-2022-4415 [medium]

  - CVE-2022-3821 [medium]

  - CVE-2020-13529 [informational]

  - CVE-2013-4392 [informational]

  - CVE-2019-20386 [informational]

  - CVE-2023-31439 [informational]

  - CVE-2023-31437 [informational]

  - CVE-2023-31438 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libudev1 (currently 241-7~deb10u9) to 241-7~deb10u10 — one upgrade clears these 14 known CVE(s).



### [high] libunbound8 1.9.0-2+deb10u3 — 16 known CVEs (dependency)


- **ID:** 392dd982534a

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 16 known CVE(s) that trivy/grype report for the dependency libunbound8 1.9.0-2+deb10u3: 3 high, 13 informational. Fixed in: 1.9.0-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (16):

  - CVE-2023-50387 [high]

  - CVE-2023-50868 [high]

  - CVE-2024-33655 [high]

  - CVE-2019-18934 [informational]

  - CVE-2019-25042 [informational]

  - CVE-2019-25032 [informational]

  - CVE-2019-25034 [informational]

  - CVE-2019-25035 [informational]

  - CVE-2019-25039 [informational]

  - CVE-2019-25038 [informational]

  - CVE-2019-25033 [informational]

  - CVE-2019-25037 [informational]

  - CVE-2019-25041 [informational]

  - CVE-2019-25036 [informational]

  - CVE-2019-25040 [informational]

  - CVE-2019-25031 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libunbound8 (currently 1.9.0-2+deb10u3) to 1.9.0-2+deb10u4 — one upgrade clears these 16 known CVE(s).



### [high] libx11-6 2:1.6.7-1+deb10u2 — 4 known CVEs (dependency)


- **ID:** 1e5edc994d7f

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libx11-6 2:1.6.7-1+deb10u2: 2 high, 2 medium. Fixed in: 2:1.6.7-1+deb10u3, 2:1.6.7-1+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2023-3138 [high]

  - CVE-2023-43787 [high]

  - CVE-2023-43785 [medium]

  - CVE-2023-43786 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libx11-6 (currently 2:1.6.7-1+deb10u2) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [high] libx11-data 2:1.6.7-1+deb10u2 — 4 known CVEs (dependency)


- **ID:** 7a472446c8ba

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libx11-data 2:1.6.7-1+deb10u2: 2 high, 2 medium. Fixed in: 2:1.6.7-1+deb10u3, 2:1.6.7-1+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2023-3138 [high]

  - CVE-2023-43787 [high]

  - CVE-2023-43785 [medium]

  - CVE-2023-43786 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libx11-data (currently 2:1.6.7-1+deb10u2) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [high] libx11-dev 2:1.6.7-1+deb10u2 — 4 known CVEs (dependency)


- **ID:** 652912b769c7

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libx11-dev 2:1.6.7-1+deb10u2: 2 high, 2 medium. Fixed in: 2:1.6.7-1+deb10u3, 2:1.6.7-1+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2023-3138 [high]

  - CVE-2023-43787 [high]

  - CVE-2023-43785 [medium]

  - CVE-2023-43786 [medium]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libx11-dev (currently 2:1.6.7-1+deb10u2) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [high] libxml2 2.9.4+dfsg1-7+deb10u5 — 10 known CVEs (dependency)


- **ID:** 489e24f3f244

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 10 known CVE(s) that trivy/grype report for the dependency libxml2 2.9.4+dfsg1-7+deb10u5: 3 high, 6 medium, 1 informational. Fixed in: 2.9.4+dfsg1-7+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (10):

  - CVE-2017-16932 [high]

  - CVE-2022-2309 [high]

  - CVE-2024-25062 [high]

  - CVE-2016-9318 [medium]

  - CVE-2023-29469 [medium]

  - CVE-2016-3709 [medium]

  - CVE-2023-28484 [medium]

  - CVE-2023-39615 [medium]

  - CVE-2023-45322 [medium]

  - CVE-2024-34459 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libxml2 (currently 2.9.4+dfsg1-7+deb10u5) to 2.9.4+dfsg1-7+deb10u6 — one upgrade clears these 10 known CVE(s).



### [high] libxml2-dev 2.9.4+dfsg1-7+deb10u5 — 10 known CVEs (dependency)


- **ID:** eca464e9c5cb

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 10 known CVE(s) that trivy/grype report for the dependency libxml2-dev 2.9.4+dfsg1-7+deb10u5: 3 high, 6 medium, 1 informational. Fixed in: 2.9.4+dfsg1-7+deb10u6. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (10):

  - CVE-2017-16932 [high]

  - CVE-2022-2309 [high]

  - CVE-2024-25062 [high]

  - CVE-2016-9318 [medium]

  - CVE-2023-29469 [medium]

  - CVE-2016-3709 [medium]

  - CVE-2023-28484 [medium]

  - CVE-2023-39615 [medium]

  - CVE-2023-45322 [medium]

  - CVE-2024-34459 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade libxml2-dev (currently 2.9.4+dfsg1-7+deb10u5) to 2.9.4+dfsg1-7+deb10u6 — one upgrade clears these 10 known CVE(s).



### [high] minimatch 3.1.2 — 3 known CVEs (dependency)


- **ID:** de9d5bc3a19c

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency minimatch 3.1.2: 3 high. Fixed in: 3.1.3, 3.1.4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - GHSA-7r86-cg39-jmmj [high]

  - GHSA-3ppc-4f35-3m26 [high]

  - GHSA-23c5-xmqv-rm74 [high]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade minimatch (currently 3.1.2) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [high] ncurses-base 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency)


- **ID:** 8a2ec668b824

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency ncurses-base 6.1+20181013-2+deb10u3: 2 high, 2 medium, 1 informational. Fixed in: 6.1+20181013-2+deb10u5, 6.1+20181013-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2021-39537 [high]

  - CVE-2023-29491 [high]

  - CVE-2020-19189 [medium]

  - CVE-2023-50495 [medium]

  - CVE-2023-45918 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade ncurses-base (currently 6.1+20181013-2+deb10u3) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [high] ncurses-bin 6.1+20181013-2+deb10u3 — 5 known CVEs (dependency)


- **ID:** 4817adafaf94

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency ncurses-bin 6.1+20181013-2+deb10u3: 2 high, 2 medium, 1 informational. Fixed in: 6.1+20181013-2+deb10u5, 6.1+20181013-2+deb10u4. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2021-39537 [high]

  - CVE-2023-29491 [high]

  - CVE-2020-19189 [medium]

  - CVE-2023-50495 [medium]

  - CVE-2023-45918 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade ncurses-bin (currently 6.1+20181013-2+deb10u3) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [high] perl 5.28.1-6+deb10u1 — 4 known CVEs (dependency)


- **ID:** 6dc25bb0dba0

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency perl 5.28.1-6+deb10u1: 2 high, 2 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2023-31484 [high]

  - CVE-2020-16156 [high]

  - CVE-2023-31486 [informational]

  - CVE-2011-4116 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade perl (currently 5.28.1-6+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [high] perl-base 5.28.1-6+deb10u1 — 4 known CVEs (dependency)


- **ID:** 6c05938aea88

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency perl-base 5.28.1-6+deb10u1: 2 high, 2 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2023-31484 [high]

  - CVE-2020-16156 [high]

  - CVE-2023-31486 [informational]

  - CVE-2011-4116 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade perl-base (currently 5.28.1-6+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [high] perl-modules-5.28 5.28.1-6+deb10u1 — 4 known CVEs (dependency)


- **ID:** 4bc922e1b15d

- **Severity:** high

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency perl-modules-5.28 5.28.1-6+deb10u1: 2 high, 2 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2023-31484 [high]

  - CVE-2020-16156 [high]

  - CVE-2023-31486 [informational]

  - CVE-2011-4116 [informational]

- **Impact:** A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.

- **Remediation:** Upgrade perl-modules-5.28 (currently 5.28.1-6+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [medium] CVE-2019-20795 in iproute2


- **ID:** 167f4a630e3a

- **Severity:** medium — **CVSS:** 4.4 CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** iproute2 4.20.0-2+deb10u1

- **Description:** iproute2 before 5.1.0 has a use-after-free in get_netnsid_from_name in ip/ipnetns.c. NOTE: security relevance may be limited to certain uses of setuid that, although not a default, are sometimes a configuration option offered to end users. Even when setuid is used, other factors (such as C library configuration) may block exploitability.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-416](https://cwe.mitre.org/data/definitions/416.html), [CVE-2019-20795](https://nvd.nist.gov/vuln/detail/CVE-2019-20795)



### [medium] CVE-2021-31879 in wget


- **ID:** fc8f5e6bfcba

- **Severity:** medium — **CVSS:** 6.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** wget 1.20.1-1.1

- **Description:** GNU Wget through 1.21.1 does not omit the Authorization header upon a redirect to a different origin, a related issue to CVE-2018-1000007.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-601](https://cwe.mitre.org/data/definitions/601.html), [CVE-2021-31879](https://nvd.nist.gov/vuln/detail/CVE-2021-31879)



### [medium] CVE-2021-46310 in libdjvulibre-dev


- **ID:** 7ceb1e207c77

- **Severity:** medium — **CVSS:** 6.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libdjvulibre-dev 3.5.27.1-10+deb10u1

- **Description:** An issue was discovered IW44Image.cpp in djvulibre 3.5.28 in allows attackers to cause a denial of service via divide by zero.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-369](https://cwe.mitre.org/data/definitions/369.html), [CVE-2021-46310](https://nvd.nist.gov/vuln/detail/CVE-2021-46310)



### [medium] CVE-2021-46310 in libdjvulibre-text


- **ID:** de10de9e290d

- **Severity:** medium — **CVSS:** 6.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libdjvulibre-text 3.5.27.1-10+deb10u1

- **Description:** An issue was discovered IW44Image.cpp in djvulibre 3.5.28 in allows attackers to cause a denial of service via divide by zero.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-369](https://cwe.mitre.org/data/definitions/369.html), [CVE-2021-46310](https://nvd.nist.gov/vuln/detail/CVE-2021-46310)



### [medium] CVE-2021-46310 in libdjvulibre21


- **ID:** 99d3d3d80aa5

- **Severity:** medium — **CVSS:** 6.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libdjvulibre21 3.5.27.1-10+deb10u1

- **Description:** An issue was discovered IW44Image.cpp in djvulibre 3.5.28 in allows attackers to cause a denial of service via divide by zero.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-369](https://cwe.mitre.org/data/definitions/369.html), [CVE-2021-46310](https://nvd.nist.gov/vuln/detail/CVE-2021-46310)



### [medium] CVE-2021-46312 in libdjvulibre-dev


- **ID:** f0ffbb158d40

- **Severity:** medium — **CVSS:** 6.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libdjvulibre-dev 3.5.27.1-10+deb10u1

- **Description:** An issue was discovered IW44EncodeCodec.cpp in djvulibre 3.5.28 in allows attackers to cause a denial of service via divide by zero.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-369](https://cwe.mitre.org/data/definitions/369.html), [CVE-2021-46312](https://nvd.nist.gov/vuln/detail/CVE-2021-46312)



### [medium] CVE-2021-46312 in libdjvulibre-text


- **ID:** 0047a102a345

- **Severity:** medium — **CVSS:** 6.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libdjvulibre-text 3.5.27.1-10+deb10u1

- **Description:** An issue was discovered IW44EncodeCodec.cpp in djvulibre 3.5.28 in allows attackers to cause a denial of service via divide by zero.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-369](https://cwe.mitre.org/data/definitions/369.html), [CVE-2021-46312](https://nvd.nist.gov/vuln/detail/CVE-2021-46312)



### [medium] CVE-2021-46312 in libdjvulibre21


- **ID:** 516fc7a04fa8

- **Severity:** medium — **CVSS:** 6.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libdjvulibre21 3.5.27.1-10+deb10u1

- **Description:** An issue was discovered IW44EncodeCodec.cpp in djvulibre 3.5.28 in allows attackers to cause a denial of service via divide by zero.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-369](https://cwe.mitre.org/data/definitions/369.html), [CVE-2021-46312](https://nvd.nist.gov/vuln/detail/CVE-2021-46312)



### [medium] CVE-2022-33068 in libharfbuzz0b


- **ID:** 30606fe678e0

- **Severity:** medium — **CVSS:** 5.5 CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libharfbuzz0b 2.3.1-1

- **Description:** An integer overflow in the component hb-ot-shape-fallback.cc of Harfbuzz v4.3.0 allows attackers to cause a Denial of Service (DoS) via unspecified vectors.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-190](https://cwe.mitre.org/data/definitions/190.html), [CVE-2022-33068](https://nvd.nist.gov/vuln/detail/CVE-2022-33068)



### [medium] CVE-2024-22365 in libpam-modules


- **ID:** 92ad724dffd7

- **Severity:** medium — **CVSS:** 5.5 CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libpam-modules 1.3.1-5

- **Description:** linux-pam (aka Linux PAM) before 1.6.0 allows attackers to cause a denial of service (blocked login process) via mkfifo because the openat call (for protect_dir) lacks O_DIRECTORY.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-664](https://cwe.mitre.org/data/definitions/664.html), [CVE-2024-22365](https://nvd.nist.gov/vuln/detail/CVE-2024-22365)



### [medium] CVE-2024-22365 in libpam-modules-bin


- **ID:** 8e155085a4aa

- **Severity:** medium — **CVSS:** 5.5 CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libpam-modules-bin 1.3.1-5

- **Description:** linux-pam (aka Linux PAM) before 1.6.0 allows attackers to cause a denial of service (blocked login process) via mkfifo because the openat call (for protect_dir) lacks O_DIRECTORY.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-664](https://cwe.mitre.org/data/definitions/664.html), [CVE-2024-22365](https://nvd.nist.gov/vuln/detail/CVE-2024-22365)



### [medium] CVE-2024-22365 in libpam-runtime


- **ID:** f104a1bb5aee

- **Severity:** medium — **CVSS:** 5.5 CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libpam-runtime 1.3.1-5

- **Description:** linux-pam (aka Linux PAM) before 1.6.0 allows attackers to cause a denial of service (blocked login process) via mkfifo because the openat call (for protect_dir) lacks O_DIRECTORY.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-664](https://cwe.mitre.org/data/definitions/664.html), [CVE-2024-22365](https://nvd.nist.gov/vuln/detail/CVE-2024-22365)



### [medium] CVE-2024-22365 in libpam0g


- **ID:** 635be4e7364a

- **Severity:** medium — **CVSS:** 5.5 CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libpam0g 1.3.1-5

- **Description:** linux-pam (aka Linux PAM) before 1.6.0 allows attackers to cause a denial of service (blocked login process) via mkfifo because the openat call (for protect_dir) lacks O_DIRECTORY.

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-664](https://cwe.mitre.org/data/definitions/664.html), [CVE-2024-22365](https://nvd.nist.gov/vuln/detail/CVE-2024-22365)



### [medium] GHSA-2g4f-4pwh-qvx6 in ajv


- **ID:** 96243a14e480

- **Severity:** medium — **CVSS:** 5.5 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:P (v4.0)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** ajv 6.12.6

- **Description:** ajv has ReDoS when using `$data` option

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 6.14.0

- **References:** [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html), [GHSA-2G4F-4PWH-QVX6](https://nvd.nist.gov/vuln/detail/GHSA-2G4F-4PWH-QVX6)



### [medium] GHSA-4mjr-xmp4-gh2g in qs


- **ID:** a7bef9b92210

- **Severity:** medium — **CVSS:** 6.3 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N (v4.0)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** qs 6.5.3

- **Description:** qs: Denial of Service via Attacker Controlled isBuffer

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 6.16.0

- **References:** [CWE-248](https://cwe.mitre.org/data/definitions/248.html), [GHSA-4MJR-XMP4-GH2G](https://nvd.nist.gov/vuln/detail/GHSA-4MJR-XMP4-GH2G)



### [medium] GHSA-6rw7-vpxm-498p in qs


- **ID:** 6116df6567f6

- **Severity:** medium — **CVSS:** 6.3 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:L (v4.0)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** qs 6.5.3

- **Description:** qs's arrayLimit bypass in its bracket notation allows DoS via memory exhaustion

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 6.14.1

- **References:** [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [GHSA-6RW7-VPXM-498P](https://nvd.nist.gov/vuln/detail/GHSA-6RW7-VPXM-498P)



### [medium] GHSA-72xf-g2v4-qvf3 in tough-cookie


- **ID:** 12c898ec757d

- **Severity:** medium — **CVSS:** 6.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** tough-cookie 2.5.0

- **Description:** tough-cookie Prototype Pollution vulnerability

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 4.1.3

- **References:** [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html), [GHSA-72XF-G2V4-QVF3](https://nvd.nist.gov/vuln/detail/GHSA-72XF-G2V4-QVF3)



### [medium] GHSA-c6wh-w8c3-cv3g in glob


- **ID:** bd47ae9d760b

- **Severity:** medium — **CVSS:** 6.3 CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N (v4.0)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** glob 7.2.3

- **Description:** Glob: Absolute `ignore` pattern silently bypassed when `root`/`cwd` path contains braces

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 14.0.6

- **References:** [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [GHSA-C6WH-W8C3-CV3G](https://nvd.nist.gov/vuln/detail/GHSA-C6WH-W8C3-CV3G)



### [medium] GHSA-p8p7-x288-28g6 in request


- **ID:** 3b089d6b44f5

- **Severity:** medium — **CVSS:** 6.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** request 2.88.2

- **Description:** Server-Side Request Forgery in Request

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade the affected package to the fixed version when practical.

- **References:** [CWE-918](https://cwe.mitre.org/data/definitions/918.html), [GHSA-P8P7-X288-28G6](https://nvd.nist.gov/vuln/detail/GHSA-P8P7-X288-28G6)



### [medium] GHSA-pfrx-2q88-qq97 in got


- **ID:** fecbc94703ee

- **Severity:** medium — **CVSS:** 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** got 6.7.1

- **Description:** Got allows a redirect to a UNIX socket

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 11.8.5

- **References:** [GHSA-PFRX-2Q88-QQ97](https://nvd.nist.gov/vuln/detail/GHSA-PFRX-2Q88-QQ97)



### [medium] GHSA-rfgr-cjwv-66j6 in semver


- **ID:** 9fa3579e0899

- **Severity:** medium — **CVSS:** 6.2 CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** semver 5.7.1

- **Description:** node-semver has Regular Expression Denial of Service (ReDoS) in range parsing

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 5.7.3

- **References:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [GHSA-RFGR-CJWV-66J6](https://nvd.nist.gov/vuln/detail/GHSA-RFGR-CJWV-66J6)



### [medium] GHSA-vcc3-ghjq-m6fr in decode-uri-component


- **ID:** 0f5100a9e623

- **Severity:** medium — **CVSS:** 6.6 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/E:U/S:N/AU:Y/R:U/V:D/RE:M/U:Amber (v4.0)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** decode-uri-component 0.2.2

- **Description:** decode-uri-component: Denial of service via exponential decoding of malformed percent-encoded input

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 0.5.0

- **References:** [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [GHSA-VCC3-GHJQ-M6FR](https://nvd.nist.gov/vuln/detail/GHSA-VCC3-GHJQ-M6FR)



### [medium] GHSA-w5hq-g745-h8pq in uuid


- **ID:** c32c81ef7965

- **Severity:** medium — **CVSS:** 6.3 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N (v4.0)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** uuid 3.4.0

- **Description:** uuid: Missing buffer bounds check in v3/v5/v6 when buf is provided

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** upgrade to 11.1.1

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [GHSA-W5HQ-G745-H8PQ](https://nvd.nist.gov/vuln/detail/GHSA-W5HQ-G745-H8PQ)



### [medium] bsdutils 1:2.33.1-0.1 — 3 known CVEs (dependency)


- **ID:** ec8ddab839de

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency bsdutils 1:2.33.1-0.1: 1 medium, 1 low, 1 informational. Fixed in: 2.33.1-0.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2021-37600 [medium]

  - CVE-2024-28085 [low]

  - CVE-2022-0563 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade bsdutils (currently 1:2.33.1-0.1) to 2.33.1-0.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [medium] fdisk 2.33.1-0.1 — 3 known CVEs (dependency)


- **ID:** b3eae90ead72

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency fdisk 2.33.1-0.1: 1 medium, 1 low, 1 informational. Fixed in: 2.33.1-0.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2021-37600 [medium]

  - CVE-2024-28085 [low]

  - CVE-2022-0563 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade fdisk (currently 2.33.1-0.1) to 2.33.1-0.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [medium] libblkid-dev 2.33.1-0.1 — 3 known CVEs (dependency)


- **ID:** 48861e1b9c8f

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libblkid-dev 2.33.1-0.1: 1 medium, 1 low, 1 informational. Fixed in: 2.33.1-0.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2021-37600 [medium]

  - CVE-2024-28085 [low]

  - CVE-2022-0563 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libblkid-dev (currently 2.33.1-0.1) to 2.33.1-0.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [medium] libblkid1 2.33.1-0.1 — 3 known CVEs (dependency)


- **ID:** a1bac0beae75

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libblkid1 2.33.1-0.1: 1 medium, 1 low, 1 informational. Fixed in: 2.33.1-0.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2021-37600 [medium]

  - CVE-2024-28085 [low]

  - CVE-2022-0563 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libblkid1 (currently 2.33.1-0.1) to 2.33.1-0.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [medium] libelf1 0.176-1.1 — 3 known CVEs (dependency)


- **ID:** 926081aa659a

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libelf1 0.176-1.1: 1 medium, 2 informational. Fixed in: 0.176-1.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2020-21047 [medium]

  - CVE-2021-33294 [informational]

  - CVE-2024-25260 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libelf1 (currently 0.176-1.1) to 0.176-1.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [medium] libfdisk1 2.33.1-0.1 — 3 known CVEs (dependency)


- **ID:** c02469f204a8

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libfdisk1 2.33.1-0.1: 1 medium, 1 low, 1 informational. Fixed in: 2.33.1-0.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2021-37600 [medium]

  - CVE-2024-28085 [low]

  - CVE-2022-0563 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libfdisk1 (currently 2.33.1-0.1) to 2.33.1-0.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [medium] libjpeg-dev 1:1.5.2-2+deb10u1 — 5 known CVEs (dependency)


- **ID:** da224b9456d5

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libjpeg-dev 1:1.5.2-2+deb10u1: 2 medium, 3 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2021-46822 [medium]

  - CVE-2020-35538 [medium]

  - CVE-2018-11813 [informational]

  - CVE-2020-17541 [informational]

  - CVE-2017-15232 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libjpeg-dev (currently 1:1.5.2-2+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [medium] libjpeg62-turbo 1:1.5.2-2+deb10u1 — 5 known CVEs (dependency)


- **ID:** d2822e178753

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libjpeg62-turbo 1:1.5.2-2+deb10u1: 2 medium, 3 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2021-46822 [medium]

  - CVE-2020-35538 [medium]

  - CVE-2018-11813 [informational]

  - CVE-2020-17541 [informational]

  - CVE-2017-15232 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libjpeg62-turbo (currently 1:1.5.2-2+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [medium] libjpeg62-turbo-dev 1:1.5.2-2+deb10u1 — 5 known CVEs (dependency)


- **ID:** 26b75a5266f8

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libjpeg62-turbo-dev 1:1.5.2-2+deb10u1: 2 medium, 3 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2021-46822 [medium]

  - CVE-2020-35538 [medium]

  - CVE-2018-11813 [informational]

  - CVE-2020-17541 [informational]

  - CVE-2017-15232 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libjpeg62-turbo-dev (currently 1:1.5.2-2+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [medium] libmariadb-dev 1:10.3.38-0+deb10u1 — 3 known CVEs (dependency)


- **ID:** 283517111826

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libmariadb-dev 1:10.3.38-0+deb10u1: 3 medium. Fixed in: 1:10.3.39-0+deb10u2, 1:10.3.39-0+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2023-22084 [medium]

  - CVE-2022-47015 [medium]

  - CVE-2024-21096 [medium]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libmariadb-dev (currently 1:10.3.38-0+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [medium] libmariadb-dev-compat 1:10.3.38-0+deb10u1 — 3 known CVEs (dependency)


- **ID:** d724cb6056cc

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libmariadb-dev-compat 1:10.3.38-0+deb10u1: 3 medium. Fixed in: 1:10.3.39-0+deb10u2, 1:10.3.39-0+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2023-22084 [medium]

  - CVE-2022-47015 [medium]

  - CVE-2024-21096 [medium]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libmariadb-dev-compat (currently 1:10.3.38-0+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [medium] libmariadb3 1:10.3.38-0+deb10u1 — 3 known CVEs (dependency)


- **ID:** 752f9d985566

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libmariadb3 1:10.3.38-0+deb10u1: 3 medium. Fixed in: 1:10.3.39-0+deb10u2, 1:10.3.39-0+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2023-22084 [medium]

  - CVE-2022-47015 [medium]

  - CVE-2024-21096 [medium]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libmariadb3 (currently 1:10.3.38-0+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [medium] libmount-dev 2.33.1-0.1 — 3 known CVEs (dependency)


- **ID:** 0163898b9dab

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libmount-dev 2.33.1-0.1: 1 medium, 1 low, 1 informational. Fixed in: 2.33.1-0.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2021-37600 [medium]

  - CVE-2024-28085 [low]

  - CVE-2022-0563 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libmount-dev (currently 2.33.1-0.1) to 2.33.1-0.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [medium] libmount1 2.33.1-0.1 — 3 known CVEs (dependency)


- **ID:** fda4e584f212

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libmount1 2.33.1-0.1: 1 medium, 1 low, 1 informational. Fixed in: 2.33.1-0.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2021-37600 [medium]

  - CVE-2024-28085 [low]

  - CVE-2022-0563 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libmount1 (currently 2.33.1-0.1) to 2.33.1-0.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [medium] libpcre16-3 2:8.39-12 — 6 known CVEs (dependency)


- **ID:** a329f61d9591

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency libpcre16-3 2:8.39-12: 1 medium, 5 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2020-14155 [medium]

  - CVE-2017-11164 [informational]

  - CVE-2019-20838 [informational]

  - CVE-2017-7246 [informational]

  - CVE-2017-7245 [informational]

  - CVE-2017-16231 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libpcre16-3 (currently 2:8.39-12) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [medium] libpcre3 2:8.39-12 — 6 known CVEs (dependency)


- **ID:** 3d75193013a0

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency libpcre3 2:8.39-12: 1 medium, 5 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2020-14155 [medium]

  - CVE-2017-11164 [informational]

  - CVE-2019-20838 [informational]

  - CVE-2017-7246 [informational]

  - CVE-2017-7245 [informational]

  - CVE-2017-16231 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libpcre3 (currently 2:8.39-12) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [medium] libpcre3-dev 2:8.39-12 — 6 known CVEs (dependency)


- **ID:** 6a411511c804

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency libpcre3-dev 2:8.39-12: 1 medium, 5 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2020-14155 [medium]

  - CVE-2017-11164 [informational]

  - CVE-2019-20838 [informational]

  - CVE-2017-7246 [informational]

  - CVE-2017-7245 [informational]

  - CVE-2017-16231 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libpcre3-dev (currently 2:8.39-12) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [medium] libpcre32-3 2:8.39-12 — 6 known CVEs (dependency)


- **ID:** 4061f863e877

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency libpcre32-3 2:8.39-12: 1 medium, 5 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2020-14155 [medium]

  - CVE-2017-11164 [informational]

  - CVE-2019-20838 [informational]

  - CVE-2017-7246 [informational]

  - CVE-2017-7245 [informational]

  - CVE-2017-16231 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libpcre32-3 (currently 2:8.39-12) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [medium] libpcrecpp0v5 2:8.39-12 — 6 known CVEs (dependency)


- **ID:** b397d4a40475

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency libpcrecpp0v5 2:8.39-12: 1 medium, 5 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2020-14155 [medium]

  - CVE-2017-11164 [informational]

  - CVE-2019-20838 [informational]

  - CVE-2017-7246 [informational]

  - CVE-2017-7245 [informational]

  - CVE-2017-16231 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libpcrecpp0v5 (currently 2:8.39-12) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [medium] libsmartcols1 2.33.1-0.1 — 3 known CVEs (dependency)


- **ID:** 6ee9d74e707a

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libsmartcols1 2.33.1-0.1: 1 medium, 1 low, 1 informational. Fixed in: 2.33.1-0.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2021-37600 [medium]

  - CVE-2024-28085 [low]

  - CVE-2022-0563 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libsmartcols1 (currently 2.33.1-0.1) to 2.33.1-0.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [medium] libuuid1 2.33.1-0.1 — 3 known CVEs (dependency)


- **ID:** 7a40c26062be

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libuuid1 2.33.1-0.1: 1 medium, 1 low, 1 informational. Fixed in: 2.33.1-0.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2021-37600 [medium]

  - CVE-2024-28085 [low]

  - CVE-2022-0563 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libuuid1 (currently 2.33.1-0.1) to 2.33.1-0.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [medium] libwmf-dev 0.2.8.4-14 — 4 known CVEs (dependency)


- **ID:** c002ae57e861

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libwmf-dev 0.2.8.4-14: 2 medium, 2 low. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2009-3546 [medium]

  - CVE-2007-3996 [medium]

  - CVE-2007-3477 [low]

  - CVE-2007-3476 [low]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libwmf-dev (currently 0.2.8.4-14) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [medium] libwmf0.2-7 0.2.8.4-14 — 4 known CVEs (dependency)


- **ID:** 38848bd15eb9

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libwmf0.2-7 0.2.8.4-14: 2 medium, 2 low. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2009-3546 [medium]

  - CVE-2007-3996 [medium]

  - CVE-2007-3477 [low]

  - CVE-2007-3476 [low]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade libwmf0.2-7 (currently 0.2.8.4-14) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [medium] login 1:4.5-1.1 — 6 known CVEs (dependency)


- **ID:** 6d2a744ba0e9

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency login 1:4.5-1.1: 1 medium, 2 low, 3 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2023-4641 [medium]

  - CVE-2018-7169 [low]

  - CVE-2023-29383 [low]

  - CVE-2007-5686 [informational]

  - CVE-2019-19882 [informational]

  - CVE-2013-4235 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade login (currently 1:4.5-1.1) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [medium] mariadb-common 1:10.3.38-0+deb10u1 — 3 known CVEs (dependency)


- **ID:** e83cf6a4e07d

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency mariadb-common 1:10.3.38-0+deb10u1: 3 medium. Fixed in: 1:10.3.39-0+deb10u2, 1:10.3.39-0+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2023-22084 [medium]

  - CVE-2022-47015 [medium]

  - CVE-2024-21096 [medium]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade mariadb-common (currently 1:10.3.38-0+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [medium] mount 2.33.1-0.1 — 3 known CVEs (dependency)


- **ID:** 3cc763e2fbb3

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency mount 2.33.1-0.1: 1 medium, 1 low, 1 informational. Fixed in: 2.33.1-0.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2021-37600 [medium]

  - CVE-2024-28085 [low]

  - CVE-2022-0563 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade mount (currently 2.33.1-0.1) to 2.33.1-0.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [medium] passwd 1:4.5-1.1 — 6 known CVEs (dependency)


- **ID:** 38f48beae111

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 6 known CVE(s) that trivy/grype report for the dependency passwd 1:4.5-1.1: 1 medium, 2 low, 3 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (6):

  - CVE-2023-4641 [medium]

  - CVE-2018-7169 [low]

  - CVE-2023-29383 [low]

  - CVE-2007-5686 [informational]

  - CVE-2019-19882 [informational]

  - CVE-2013-4235 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade passwd (currently 1:4.5-1.1) to a patched release (see per-CVE fixes) — one upgrade clears these 6 known CVE(s).



### [medium] tar 1.30+dfsg-6 — 5 known CVEs (dependency)


- **ID:** cdac777b8c47

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency tar 1.30+dfsg-6: 1 medium, 4 informational. Fixed in: 1.30+dfsg-6+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2023-39804 [medium]

  - CVE-2005-2541 [informational]

  - CVE-2019-9923 [informational]

  - CVE-2022-48303 [informational]

  - CVE-2021-20193 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade tar (currently 1.30+dfsg-6) to 1.30+dfsg-6+deb10u1 — one upgrade clears these 5 known CVE(s).



### [medium] util-linux 2.33.1-0.1 — 3 known CVEs (dependency)


- **ID:** 9455c95263d6

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency util-linux 2.33.1-0.1: 1 medium, 1 low, 1 informational. Fixed in: 2.33.1-0.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2021-37600 [medium]

  - CVE-2024-28085 [low]

  - CVE-2022-0563 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade util-linux (currently 2.33.1-0.1) to 2.33.1-0.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [medium] uuid-dev 2.33.1-0.1 — 3 known CVEs (dependency)


- **ID:** 569aaa24fa39

- **Severity:** medium

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency uuid-dev 2.33.1-0.1: 1 medium, 1 low, 1 informational. Fixed in: 2.33.1-0.1+deb10u1. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2021-37600 [medium]

  - CVE-2024-28085 [low]

  - CVE-2022-0563 [informational]

- **Impact:** A medium-severity issue that could weaken the security posture or aid a larger attack.

- **Remediation:** Upgrade uuid-dev (currently 2.33.1-0.1) to 2.33.1-0.1+deb10u1 — one upgrade clears these 3 known CVE(s).



### [low] CVE-2016-2781 in coreutils


- **ID:** f7ebae6c2749

- **Severity:** low

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** coreutils 8.30-3

- **Description:** chroot in GNU coreutils, when used with --userspec, allows local users to escape to the parent session via a crafted TIOCSTI ioctl call, which pushes characters to the terminal's input buffer.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [CVE-2016-2781](https://nvd.nist.gov/vuln/detail/CVE-2016-2781)



### [low] CVE-2019-14855 in dirmngr


- **ID:** 8cfde1467cbf

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** dirmngr 2.2.12-1+deb10u2

- **Description:** A flaw was found in the way certificate signatures could be forged using collisions found in the SHA-1 algorithm. An attacker could use this weakness to create forged certificate signatures. This issue affects GnuPG versions before 2.2.18.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-326](https://cwe.mitre.org/data/definitions/326.html), [CVE-2019-14855](https://nvd.nist.gov/vuln/detail/CVE-2019-14855)



### [low] CVE-2019-14855 in gnupg


- **ID:** 4eba58b1a05b

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gnupg 2.2.12-1+deb10u2

- **Description:** A flaw was found in the way certificate signatures could be forged using collisions found in the SHA-1 algorithm. An attacker could use this weakness to create forged certificate signatures. This issue affects GnuPG versions before 2.2.18.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-326](https://cwe.mitre.org/data/definitions/326.html), [CVE-2019-14855](https://nvd.nist.gov/vuln/detail/CVE-2019-14855)



### [low] CVE-2019-14855 in gnupg-l10n


- **ID:** 7982a9731be2

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gnupg-l10n 2.2.12-1+deb10u2

- **Description:** A flaw was found in the way certificate signatures could be forged using collisions found in the SHA-1 algorithm. An attacker could use this weakness to create forged certificate signatures. This issue affects GnuPG versions before 2.2.18.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-326](https://cwe.mitre.org/data/definitions/326.html), [CVE-2019-14855](https://nvd.nist.gov/vuln/detail/CVE-2019-14855)



### [low] CVE-2019-14855 in gnupg-utils


- **ID:** 3070e12709d2

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gnupg-utils 2.2.12-1+deb10u2

- **Description:** A flaw was found in the way certificate signatures could be forged using collisions found in the SHA-1 algorithm. An attacker could use this weakness to create forged certificate signatures. This issue affects GnuPG versions before 2.2.18.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-326](https://cwe.mitre.org/data/definitions/326.html), [CVE-2019-14855](https://nvd.nist.gov/vuln/detail/CVE-2019-14855)



### [low] CVE-2019-14855 in gpg


- **ID:** 6ac18e4a8f0c

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpg 2.2.12-1+deb10u2

- **Description:** A flaw was found in the way certificate signatures could be forged using collisions found in the SHA-1 algorithm. An attacker could use this weakness to create forged certificate signatures. This issue affects GnuPG versions before 2.2.18.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-326](https://cwe.mitre.org/data/definitions/326.html), [CVE-2019-14855](https://nvd.nist.gov/vuln/detail/CVE-2019-14855)



### [low] CVE-2019-14855 in gpg-agent


- **ID:** 174925855ef8

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpg-agent 2.2.12-1+deb10u2

- **Description:** A flaw was found in the way certificate signatures could be forged using collisions found in the SHA-1 algorithm. An attacker could use this weakness to create forged certificate signatures. This issue affects GnuPG versions before 2.2.18.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-326](https://cwe.mitre.org/data/definitions/326.html), [CVE-2019-14855](https://nvd.nist.gov/vuln/detail/CVE-2019-14855)



### [low] CVE-2019-14855 in gpg-wks-client


- **ID:** 4effd870ebf8

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpg-wks-client 2.2.12-1+deb10u2

- **Description:** A flaw was found in the way certificate signatures could be forged using collisions found in the SHA-1 algorithm. An attacker could use this weakness to create forged certificate signatures. This issue affects GnuPG versions before 2.2.18.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-326](https://cwe.mitre.org/data/definitions/326.html), [CVE-2019-14855](https://nvd.nist.gov/vuln/detail/CVE-2019-14855)



### [low] CVE-2019-14855 in gpg-wks-server


- **ID:** e46b962dffb7

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpg-wks-server 2.2.12-1+deb10u2

- **Description:** A flaw was found in the way certificate signatures could be forged using collisions found in the SHA-1 algorithm. An attacker could use this weakness to create forged certificate signatures. This issue affects GnuPG versions before 2.2.18.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-326](https://cwe.mitre.org/data/definitions/326.html), [CVE-2019-14855](https://nvd.nist.gov/vuln/detail/CVE-2019-14855)



### [low] CVE-2019-14855 in gpgconf


- **ID:** a9678cfdc47f

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpgconf 2.2.12-1+deb10u2

- **Description:** A flaw was found in the way certificate signatures could be forged using collisions found in the SHA-1 algorithm. An attacker could use this weakness to create forged certificate signatures. This issue affects GnuPG versions before 2.2.18.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-326](https://cwe.mitre.org/data/definitions/326.html), [CVE-2019-14855](https://nvd.nist.gov/vuln/detail/CVE-2019-14855)



### [low] CVE-2019-14855 in gpgsm


- **ID:** a529bc52fdbc

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpgsm 2.2.12-1+deb10u2

- **Description:** A flaw was found in the way certificate signatures could be forged using collisions found in the SHA-1 algorithm. An attacker could use this weakness to create forged certificate signatures. This issue affects GnuPG versions before 2.2.18.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-326](https://cwe.mitre.org/data/definitions/326.html), [CVE-2019-14855](https://nvd.nist.gov/vuln/detail/CVE-2019-14855)



### [low] CVE-2019-14855 in gpgv


- **ID:** fb4de86289de

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpgv 2.2.12-1+deb10u2

- **Description:** A flaw was found in the way certificate signatures could be forged using collisions found in the SHA-1 algorithm. An attacker could use this weakness to create forged certificate signatures. This issue affects GnuPG versions before 2.2.18.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-326](https://cwe.mitre.org/data/definitions/326.html), [CVE-2019-14855](https://nvd.nist.gov/vuln/detail/CVE-2019-14855)



### [low] CVE-2019-17543 in liblz4-1


- **ID:** fb4010624033

- **Severity:** low

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** liblz4-1 1.8.3-1+deb10u1

- **Description:** LZ4 before 1.9.2 has a heap-based buffer overflow in LZ4_write32 (related to LZ4_compress_destSize), affecting applications that call LZ4_compress_fast with a large input. (This issue can also lead to data corruption.) NOTE: the vendor states "only a few specific / uncommon usages of the API are at risk."

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2019-17543](https://nvd.nist.gov/vuln/detail/CVE-2019-17543)



### [low] CVE-2023-4016 in libprocps7


- **ID:** 2cd5e52a5e83

- **Severity:** low — **CVSS:** 3.3 CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L (v3.1)

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libprocps7 2:3.3.15-2

- **Description:** Under some circumstances, this weakness allows a user who has access to run the “ps” utility on a machine, the ability to write almost unlimited amounts of unfiltered data into the process heap.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-122](https://cwe.mitre.org/data/definitions/122.html), [CVE-2023-4016](https://nvd.nist.gov/vuln/detail/CVE-2023-4016)



### [low] CVE-2023-4016 in procps


- **ID:** 9d0e260684fd

- **Severity:** low — **CVSS:** 3.3 CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L (v3.1)

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** procps 2:3.3.15-2

- **Description:** Under some circumstances, this weakness allows a user who has access to run the “ps” utility on a machine, the ability to write almost unlimited amounts of unfiltered data into the process heap.

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Review the affected package; upgrade when a fix is available.

- **References:** [CWE-122](https://cwe.mitre.org/data/definitions/122.html), [CVE-2023-4016](https://nvd.nist.gov/vuln/detail/CVE-2023-4016)



### [low] GHSA-78xj-cgh5-2h22 in ip


- **ID:** 82bbfe84f55b

- **Severity:** low

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** ip 1.1.5

- **Description:** NPM IP package incorrectly identifies some private IP addresses as public

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** upgrade to 1.1.9

- **References:** [CWE-918](https://cwe.mitre.org/data/definitions/918.html), [GHSA-78XJ-CGH5-2H22](https://nvd.nist.gov/vuln/detail/GHSA-78XJ-CGH5-2H22)



### [low] libcairo-gobject2 1.16.0-4+deb10u1 — 4 known CVEs (dependency)


- **ID:** 2559a2ca3b95

- **Severity:** low

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libcairo-gobject2 1.16.0-4+deb10u1: 4 low. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2019-6462 [low]

  - CVE-2019-6461 [low]

  - CVE-2017-7475 [low]

  - CVE-2018-18064 [low]

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Upgrade libcairo-gobject2 (currently 1.16.0-4+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [low] libcairo-script-interpreter2 1.16.0-4+deb10u1 — 4 known CVEs (dependency)


- **ID:** 09741a2cb3d3

- **Severity:** low

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libcairo-script-interpreter2 1.16.0-4+deb10u1: 4 low. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2019-6462 [low]

  - CVE-2019-6461 [low]

  - CVE-2017-7475 [low]

  - CVE-2018-18064 [low]

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Upgrade libcairo-script-interpreter2 (currently 1.16.0-4+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [low] libcairo2 1.16.0-4+deb10u1 — 4 known CVEs (dependency)


- **ID:** 682d286004da

- **Severity:** low

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libcairo2 1.16.0-4+deb10u1: 4 low. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2019-6462 [low]

  - CVE-2019-6461 [low]

  - CVE-2017-7475 [low]

  - CVE-2018-18064 [low]

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Upgrade libcairo2 (currently 1.16.0-4+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [low] libcairo2-dev 1.16.0-4+deb10u1 — 4 known CVEs (dependency)


- **ID:** 277473fd4d13

- **Severity:** low

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libcairo2-dev 1.16.0-4+deb10u1: 4 low. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2019-6462 [low]

  - CVE-2019-6461 [low]

  - CVE-2017-7475 [low]

  - CVE-2018-18064 [low]

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Upgrade libcairo2-dev (currently 1.16.0-4+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [low] libcroco3 0.6.12-3 — 3 known CVEs (dependency)


- **ID:** 422ad59f86f8

- **Severity:** low

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 3 known CVE(s) that trivy/grype report for the dependency libcroco3 0.6.12-3: 3 low. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (3):

  - CVE-2017-8871 [low]

  - CVE-2017-8834 [low]

  - CVE-2020-12825 [low]

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Upgrade libcroco3 (currently 0.6.12-3) to a patched release (see per-CVE fixes) — one upgrade clears these 3 known CVE(s).



### [low] libopenexr-dev 2.2.1-4.1+deb10u2 — 5 known CVEs (dependency)


- **ID:** ced7c311f9a1

- **Severity:** low

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libopenexr-dev 2.2.1-4.1+deb10u2: 1 low, 4 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2024-31047 [low]

  - CVE-2018-18443 [informational]

  - CVE-2021-20304 [informational]

  - CVE-2017-14988 [informational]

  - CVE-2021-26945 [informational]

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Upgrade libopenexr-dev (currently 2.2.1-4.1+deb10u2) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [low] libopenexr23 2.2.1-4.1+deb10u2 — 5 known CVEs (dependency)


- **ID:** a1e8719d8f1d

- **Severity:** low

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 5 known CVE(s) that trivy/grype report for the dependency libopenexr23 2.2.1-4.1+deb10u2: 1 low, 4 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (5):

  - CVE-2024-31047 [low]

  - CVE-2018-18443 [informational]

  - CVE-2021-20304 [informational]

  - CVE-2017-14988 [informational]

  - CVE-2021-26945 [informational]

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Upgrade libopenexr23 (currently 2.2.1-4.1+deb10u2) to a patched release (see per-CVE fixes) — one upgrade clears these 5 known CVE(s).



### [low] libsepol1 2.8-1 — 4 known CVEs (dependency)


- **ID:** 9481026d7f9c

- **Severity:** low

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libsepol1 2.8-1: 4 low. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2021-36086 [low]

  - CVE-2021-36087 [low]

  - CVE-2021-36084 [low]

  - CVE-2021-36085 [low]

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Upgrade libsepol1 (currently 2.8-1) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [low] libsepol1-dev 2.8-1 — 4 known CVEs (dependency)


- **ID:** d3ce23cf1d8e

- **Severity:** low

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libsepol1-dev 2.8-1: 4 low. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2021-36086 [low]

  - CVE-2021-36087 [low]

  - CVE-2021-36084 [low]

  - CVE-2021-36085 [low]

- **Impact:** A low-severity issue with limited direct impact; worth addressing as part of general hardening.

- **Remediation:** Upgrade libsepol1-dev (currently 2.8-1) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [informational] CVE-2008-1687 in m4


- **ID:** 84981055980b

- **Severity:** informational

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** m4 1.4.18-2

- **Description:** The (1) maketemp and (2) mkstemp builtin functions in GNU m4 before 1.4.11 do not quote their output when a file is created, which might allow context-dependent attackers to trigger a macro expansion, leading to unspecified use of an incorrect filename.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CVE-2008-1687](https://nvd.nist.gov/vuln/detail/CVE-2008-1687)



### [informational] CVE-2008-1688 in m4


- **ID:** e9f904de04bf

- **Severity:** informational

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** m4 1.4.18-2

- **Description:** Unspecified vulnerability in GNU m4 before 1.4.11 might allow context-dependent attackers to execute arbitrary code, related to improper handling of filenames specified with the -F option.  NOTE: it is not clear when this issue crosses privilege boundaries.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CVE-2008-1688](https://nvd.nist.gov/vuln/detail/CVE-2008-1688)



### [informational] CVE-2008-4108 in libpython-stdlib


- **ID:** 36596d37949a

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libpython-stdlib 2.7.16-1

- **Description:** Tools/faqwiz/move-faqwiz.sh (aka the generic FAQ wizard moving tool) in Python 2.4.5 might allow local users to overwrite arbitrary files via a symlink attack on a tmp$RANDOM.tmp temporary file.  NOTE: there may not be common usage scenarios in which tmp$RANDOM.tmp is located in an untrusted directory.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-59](https://cwe.mitre.org/data/definitions/59.html), [CVE-2008-4108](https://nvd.nist.gov/vuln/detail/CVE-2008-4108)



### [informational] CVE-2008-4108 in libpython2-stdlib


- **ID:** 06d053f1dea5

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libpython2-stdlib 2.7.16-1

- **Description:** Tools/faqwiz/move-faqwiz.sh (aka the generic FAQ wizard moving tool) in Python 2.4.5 might allow local users to overwrite arbitrary files via a symlink attack on a tmp$RANDOM.tmp temporary file.  NOTE: there may not be common usage scenarios in which tmp$RANDOM.tmp is located in an untrusted directory.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-59](https://cwe.mitre.org/data/definitions/59.html), [CVE-2008-4108](https://nvd.nist.gov/vuln/detail/CVE-2008-4108)



### [informational] CVE-2008-4108 in python


- **ID:** 59ffa377498f

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** python 2.7.16-1

- **Description:** Tools/faqwiz/move-faqwiz.sh (aka the generic FAQ wizard moving tool) in Python 2.4.5 might allow local users to overwrite arbitrary files via a symlink attack on a tmp$RANDOM.tmp temporary file.  NOTE: there may not be common usage scenarios in which tmp$RANDOM.tmp is located in an untrusted directory.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-59](https://cwe.mitre.org/data/definitions/59.html), [CVE-2008-4108](https://nvd.nist.gov/vuln/detail/CVE-2008-4108)



### [informational] CVE-2008-4108 in python-minimal


- **ID:** 0cc2d9e0f897

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** python-minimal 2.7.16-1

- **Description:** Tools/faqwiz/move-faqwiz.sh (aka the generic FAQ wizard moving tool) in Python 2.4.5 might allow local users to overwrite arbitrary files via a symlink attack on a tmp$RANDOM.tmp temporary file.  NOTE: there may not be common usage scenarios in which tmp$RANDOM.tmp is located in an untrusted directory.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-59](https://cwe.mitre.org/data/definitions/59.html), [CVE-2008-4108](https://nvd.nist.gov/vuln/detail/CVE-2008-4108)



### [informational] CVE-2008-4108 in python2


- **ID:** 8b5c43f36b48

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** python2 2.7.16-1

- **Description:** Tools/faqwiz/move-faqwiz.sh (aka the generic FAQ wizard moving tool) in Python 2.4.5 might allow local users to overwrite arbitrary files via a symlink attack on a tmp$RANDOM.tmp temporary file.  NOTE: there may not be common usage scenarios in which tmp$RANDOM.tmp is located in an untrusted directory.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-59](https://cwe.mitre.org/data/definitions/59.html), [CVE-2008-4108](https://nvd.nist.gov/vuln/detail/CVE-2008-4108)



### [informational] CVE-2008-4108 in python2-minimal


- **ID:** 358b5be767c1

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** python2-minimal 2.7.16-1

- **Description:** Tools/faqwiz/move-faqwiz.sh (aka the generic FAQ wizard moving tool) in Python 2.4.5 might allow local users to overwrite arbitrary files via a symlink attack on a tmp$RANDOM.tmp temporary file.  NOTE: there may not be common usage scenarios in which tmp$RANDOM.tmp is located in an untrusted directory.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-59](https://cwe.mitre.org/data/definitions/59.html), [CVE-2008-4108](https://nvd.nist.gov/vuln/detail/CVE-2008-4108)



### [informational] CVE-2011-3374 in apt


- **ID:** 906808476c84

- **Severity:** informational

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** apt 1.8.2.3

- **Description:** It was found that apt-key in apt, all versions, do not correctly validate gpg keys with the master keyring, leading to a potential man-in-the-middle attack.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-347](https://cwe.mitre.org/data/definitions/347.html), [CVE-2011-3374](https://nvd.nist.gov/vuln/detail/CVE-2011-3374)



### [informational] CVE-2011-3374 in libapt-pkg5.0


- **ID:** dbed123034e9

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libapt-pkg5.0 1.8.2.3

- **Description:** It was found that apt-key in apt, all versions, do not correctly validate gpg keys with the master keyring, leading to a potential man-in-the-middle attack.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-347](https://cwe.mitre.org/data/definitions/347.html), [CVE-2011-3374](https://nvd.nist.gov/vuln/detail/CVE-2011-3374)



### [informational] CVE-2012-2663 in libxtables12


- **ID:** 2e5f548f4940

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libxtables12 1.8.2-4

- **Description:** extensions/libxt_tcp.c in iptables through 1.4.21 does not match TCP SYN+FIN packets in --syn rules, which might allow remote attackers to bypass intended firewall restrictions via crafted packets.  NOTE: the CVE-2012-6638 fix makes this issue less relevant.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CVE-2012-2663](https://nvd.nist.gov/vuln/detail/CVE-2012-2663)



### [informational] CVE-2015-9019 in libxslt1-dev


- **ID:** 426cce3dde5f

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libxslt1-dev 1.1.32-2.2~deb10u2

- **Description:** In libxslt 1.1.29 and earlier, the EXSLT math.random function was not initialized with a random seed during startup, which could cause usage of this function to produce predictable outputs.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-330](https://cwe.mitre.org/data/definitions/330.html), [CVE-2015-9019](https://nvd.nist.gov/vuln/detail/CVE-2015-9019)



### [informational] CVE-2015-9019 in libxslt1.1


- **ID:** 34d4228c9478

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libxslt1.1 1.1.32-2.2~deb10u2

- **Description:** In libxslt 1.1.29 and earlier, the EXSLT math.random function was not initialized with a random seed during startup, which could cause usage of this function to produce predictable outputs.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-330](https://cwe.mitre.org/data/definitions/330.html), [CVE-2015-9019](https://nvd.nist.gov/vuln/detail/CVE-2015-9019)



### [informational] CVE-2017-18018 in coreutils


- **ID:** d2e9d823c582

- **Severity:** informational

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** coreutils 8.30-3

- **Description:** In GNU Coreutils through 8.29, chown-core.c in chown and chgrp does not prevent replacement of a plain file with a symlink during use of the POSIX "-R -L" options, which allows local users to modify the ownership of arbitrary files by leveraging a race condition.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-362](https://cwe.mitre.org/data/definitions/362.html), [CVE-2017-18018](https://nvd.nist.gov/vuln/detail/CVE-2017-18018)



### [informational] CVE-2017-9937 in libjbig-dev


- **ID:** 4b5293ca8a22

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libjbig-dev 2.1-3.1+b2

- **Description:** In LibTIFF 4.0.8, there is a memory malloc failure in tif_jbig.c. A crafted TIFF document can lead to an abort resulting in a remote denial of service attack.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-119](https://cwe.mitre.org/data/definitions/119.html), [CVE-2017-9937](https://nvd.nist.gov/vuln/detail/CVE-2017-9937)



### [informational] CVE-2017-9937 in libjbig0


- **ID:** 6d779ed51487

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libjbig0 2.1-3.1+b2

- **Description:** In LibTIFF 4.0.8, there is a memory malloc failure in tif_jbig.c. A crafted TIFF document can lead to an abort resulting in a remote denial of service attack.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-119](https://cwe.mitre.org/data/definitions/119.html), [CVE-2017-9937](https://nvd.nist.gov/vuln/detail/CVE-2017-9937)



### [informational] CVE-2018-1000654 in libtasn1-6


- **ID:** 14a3b9d82f40

- **Severity:** informational

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** libtasn1-6 4.13-3+deb10u1

- **Description:** GNU Libtasn1-4.13 libtasn1-4.13 version libtasn1-4.13, libtasn1-4.12 contains a DoS, specifically CPU usage will reach 100% when running asn1Paser against the POC due to an issue in _asn1_expand_object_id(p_tree), after a long time, the program will be killed. This attack appears to be exploitable via parsing a crafted file.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CVE-2018-1000654](https://nvd.nist.gov/vuln/detail/CVE-2018-1000654)



### [informational] CVE-2018-1000654 in libtasn1-6-dev


- **ID:** f4deebbb47bb

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libtasn1-6-dev 4.13-3+deb10u1

- **Description:** GNU Libtasn1-4.13 libtasn1-4.13 version libtasn1-4.13, libtasn1-4.12 contains a DoS, specifically CPU usage will reach 100% when running asn1Paser against the POC due to an issue in _asn1_expand_object_id(p_tree), after a long time, the program will be killed. This attack appears to be exploitable via parsing a crafted file.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CVE-2018-1000654](https://nvd.nist.gov/vuln/detail/CVE-2018-1000654)



### [informational] CVE-2019-11360 in libxtables12


- **ID:** 050affc120fc

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libxtables12 1.8.2-4

- **Description:** A buffer overflow in iptables-restore in netfilter iptables 1.8.2 allows an attacker to (at least) crash the program or potentially gain code execution via a specially crafted iptables-save file. This is related to add_param_to_argv in xshared.c.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2019-11360](https://nvd.nist.gov/vuln/detail/CVE-2019-11360)



### [informational] CVE-2019-18276 in bash


- **ID:** fb4ea378fe52

- **Severity:** informational

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** bash 5.0-4

- **Description:** An issue was discovered in disable_priv_mode in shell.c in GNU Bash through 5.0 patch 11. By default, if Bash is run with its effective UID not equal to its real UID, it will drop privileges by setting its effective UID to its real UID. However, it does so incorrectly. On Linux and other systems that support "saved UID" functionality, the saved UID is not dropped. An attacker with command execution in the shell can use "enable -f" for runtime loading of a new builtin, which can be a shared object that calls setuid() and therefore regains privileges. However, binaries running with an effective UID of 0 are unaffected.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-273](https://cwe.mitre.org/data/definitions/273.html), [CVE-2019-18276](https://nvd.nist.gov/vuln/detail/CVE-2019-18276)



### [informational] CVE-2019-8457 in libdb5.3


- **ID:** a19da5400f54

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libdb5.3 5.3.28+dfsg1-0.5

- **Description:** SQLite3 from 3.6.0 to and including 3.27.2 is vulnerable to heap out-of-bound read in the rtreenode() function when handling invalid rtree tables.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-125](https://cwe.mitre.org/data/definitions/125.html), [CVE-2019-8457](https://nvd.nist.gov/vuln/detail/CVE-2019-8457)



### [informational] CVE-2019-8457 in libdb5.3-dev


- **ID:** dc86165d92f9

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libdb5.3-dev 5.3.28+dfsg1-0.5

- **Description:** SQLite3 from 3.6.0 to and including 3.27.2 is vulnerable to heap out-of-bound read in the rtreenode() function when handling invalid rtree tables.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-125](https://cwe.mitre.org/data/definitions/125.html), [CVE-2019-8457](https://nvd.nist.gov/vuln/detail/CVE-2019-8457)



### [informational] CVE-2019-9893 in libseccomp2


- **ID:** a2c9b10df735

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libseccomp2 2.3.3-4

- **Description:** libseccomp before 2.4.0 did not correctly generate 64-bit syscall argument comparisons using the arithmetic operators (LT, GT, LE, GE), which might able to lead to bypassing seccomp filters and potential privilege escalations.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CVE-2019-9893](https://nvd.nist.gov/vuln/detail/CVE-2019-9893)



### [informational] CVE-2021-4217 in unzip


- **ID:** c75db3706530

- **Severity:** informational

- **Confidence:** 0.95

- **Status:** candidate

- **Source:** grype

- **Location:** unzip 6.0-23+deb10u3

- **Description:** A flaw was found in unzip. The vulnerability occurs due to improper handling of Unicode strings, which can lead to a null pointer dereference. This flaw allows an attacker to input a specially crafted zip file, leading to a crash or code execution.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-476](https://cwe.mitre.org/data/definitions/476.html), [CVE-2021-4217](https://nvd.nist.gov/vuln/detail/CVE-2021-4217)



### [informational] CVE-2022-31782 in libfreetype6


- **ID:** 10eba135598b

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libfreetype6 2.9.1-3+deb10u3

- **Description:** ftbench.c in FreeType Demo Programs through 2.12.1 has a heap-based buffer overflow.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-31782](https://nvd.nist.gov/vuln/detail/CVE-2022-31782)



### [informational] CVE-2022-31782 in libfreetype6-dev


- **ID:** 5e7e3abc758d

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libfreetype6-dev 2.9.1-3+deb10u3

- **Description:** ftbench.c in FreeType Demo Programs through 2.12.1 has a heap-based buffer overflow.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-31782](https://nvd.nist.gov/vuln/detail/CVE-2022-31782)



### [informational] CVE-2022-3219 in dirmngr


- **ID:** dea4f6121e40

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** dirmngr 2.2.12-1+deb10u2

- **Description:** GnuPG can be made to spin on a relatively small input by (for example) crafting a public key with thousands of signatures attached, compressed down to just a few KB.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-3219](https://nvd.nist.gov/vuln/detail/CVE-2022-3219)



### [informational] CVE-2022-3219 in gnupg


- **ID:** 86a022c17743

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gnupg 2.2.12-1+deb10u2

- **Description:** GnuPG can be made to spin on a relatively small input by (for example) crafting a public key with thousands of signatures attached, compressed down to just a few KB.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-3219](https://nvd.nist.gov/vuln/detail/CVE-2022-3219)



### [informational] CVE-2022-3219 in gnupg-l10n


- **ID:** 403b778cc14a

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gnupg-l10n 2.2.12-1+deb10u2

- **Description:** GnuPG can be made to spin on a relatively small input by (for example) crafting a public key with thousands of signatures attached, compressed down to just a few KB.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-3219](https://nvd.nist.gov/vuln/detail/CVE-2022-3219)



### [informational] CVE-2022-3219 in gnupg-utils


- **ID:** dd0f1f855578

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gnupg-utils 2.2.12-1+deb10u2

- **Description:** GnuPG can be made to spin on a relatively small input by (for example) crafting a public key with thousands of signatures attached, compressed down to just a few KB.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-3219](https://nvd.nist.gov/vuln/detail/CVE-2022-3219)



### [informational] CVE-2022-3219 in gpg


- **ID:** 125767d8d07c

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpg 2.2.12-1+deb10u2

- **Description:** GnuPG can be made to spin on a relatively small input by (for example) crafting a public key with thousands of signatures attached, compressed down to just a few KB.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-3219](https://nvd.nist.gov/vuln/detail/CVE-2022-3219)



### [informational] CVE-2022-3219 in gpg-agent


- **ID:** 9eb256556756

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpg-agent 2.2.12-1+deb10u2

- **Description:** GnuPG can be made to spin on a relatively small input by (for example) crafting a public key with thousands of signatures attached, compressed down to just a few KB.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-3219](https://nvd.nist.gov/vuln/detail/CVE-2022-3219)



### [informational] CVE-2022-3219 in gpg-wks-client


- **ID:** ad8054cfc686

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpg-wks-client 2.2.12-1+deb10u2

- **Description:** GnuPG can be made to spin on a relatively small input by (for example) crafting a public key with thousands of signatures attached, compressed down to just a few KB.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-3219](https://nvd.nist.gov/vuln/detail/CVE-2022-3219)



### [informational] CVE-2022-3219 in gpg-wks-server


- **ID:** 65868b7b89d7

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpg-wks-server 2.2.12-1+deb10u2

- **Description:** GnuPG can be made to spin on a relatively small input by (for example) crafting a public key with thousands of signatures attached, compressed down to just a few KB.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-3219](https://nvd.nist.gov/vuln/detail/CVE-2022-3219)



### [informational] CVE-2022-3219 in gpgconf


- **ID:** 4d98d540347c

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpgconf 2.2.12-1+deb10u2

- **Description:** GnuPG can be made to spin on a relatively small input by (for example) crafting a public key with thousands of signatures attached, compressed down to just a few KB.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-3219](https://nvd.nist.gov/vuln/detail/CVE-2022-3219)



### [informational] CVE-2022-3219 in gpgsm


- **ID:** 3b013c42824b

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpgsm 2.2.12-1+deb10u2

- **Description:** GnuPG can be made to spin on a relatively small input by (for example) crafting a public key with thousands of signatures attached, compressed down to just a few KB.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-3219](https://nvd.nist.gov/vuln/detail/CVE-2022-3219)



### [informational] CVE-2022-3219 in gpgv


- **ID:** d9ac7fd3ef73

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** gpgv 2.2.12-1+deb10u2

- **Description:** GnuPG can be made to spin on a relatively small input by (for example) crafting a public key with thousands of signatures attached, compressed down to just a few KB.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-787](https://cwe.mitre.org/data/definitions/787.html), [CVE-2022-3219](https://nvd.nist.gov/vuln/detail/CVE-2022-3219)



### [informational] CVE-2022-41409 in libpcre2-8-0


- **ID:** df38ac762a94

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libpcre2-8-0 10.32-5+deb10u1

- **Description:** Integer overflow vulnerability in pcre2test before 10.41 allows attackers to cause a denial of service or other unspecified impacts via negative input.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-190](https://cwe.mitre.org/data/definitions/190.html), [CVE-2022-41409](https://nvd.nist.gov/vuln/detail/CVE-2022-41409)



### [informational] CVE-2023-37769 in libpixman-1-0


- **ID:** c5fb47d7f5f5

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libpixman-1-0 0.36.0-1+deb10u1

- **Description:** stress-test master commit e4c878 was discovered to contain a FPE vulnerability via the component combine_inner at /pixman-combine-float.c.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-369](https://cwe.mitre.org/data/definitions/369.html), [CVE-2023-37769](https://nvd.nist.gov/vuln/detail/CVE-2023-37769)



### [informational] CVE-2023-37769 in libpixman-1-dev


- **ID:** 87fc48e43b2a

- **Severity:** informational

- **Confidence:** 0.80

- **Status:** candidate

- **Source:** grype

- **Location:** libpixman-1-dev 0.36.0-1+deb10u1

- **Description:** stress-test master commit e4c878 was discovered to contain a FPE vulnerability via the component combine_inner at /pixman-combine-float.c.

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Review the listed component; no immediate action required.

- **References:** [CWE-369](https://cwe.mitre.org/data/definitions/369.html), [CVE-2023-37769](https://nvd.nist.gov/vuln/detail/CVE-2023-37769)



### [informational] binutils 2.31.1-16 — 89 known CVEs (dependency)


- **ID:** 331a12beadb6

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 89 known CVE(s) that trivy/grype report for the dependency binutils 2.31.1-16: 89 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (89):

  - CVE-2018-12698 [informational]

  - CVE-2018-12697 [informational]

  - CVE-2018-12699 [informational]

  - CVE-2021-20294 [informational]

  - CVE-2018-12934 [informational]

  - CVE-2019-17450 [informational]

  - CVE-2018-20712 [informational]

  - CVE-2019-1010180 [informational]

  - CVE-2018-18483 [informational]

  - CVE-2019-17451 [informational]

  - CVE-2019-14250 [informational]

  - CVE-2018-18605 [informational]

  - CVE-2018-18606 [informational]

  - CVE-2018-18607 [informational]

  - CVE-2018-20651 [informational]

  - CVE-2018-19932 [informational]

  - CVE-2019-9077 [informational]

  - CVE-2018-20671 [informational]

  - CVE-2021-3530 [informational]

  - CVE-2018-18484 [informational]

  - CVE-2018-17794 [informational]

  - CVE-2018-18309 [informational]

  - CVE-2018-20002 [informational]

  - CVE-2019-12972 [informational]

  - CVE-2018-20623 [informational]

  - CVE-2019-9071 [informational]

  - CVE-2018-18700 [informational]

  - CVE-2018-18701 [informational]

  - CVE-2019-9075 [informational]

  - CVE-2019-9070 [informational]

  - CVE-2018-20673 [informational]

  - CVE-2018-19931 [informational]

  - CVE-2021-3826 [informational]

  - CVE-2019-9074 [informational]

  - CVE-2019-14444 [informational]

  - CVE-2021-45078 [informational]

  - CVE-2017-13716 [informational]

  - CVE-2018-17360 [informational]

  - CVE-2018-17358 [informational]

  - CVE-2018-17985 [informational]

  - CVE-2018-17359 [informational]

  - CVE-2021-20284 [informational]

  - CVE-2018-9996 [informational]

  - CVE-2020-35507 [informational]

  - CVE-2020-35495 [informational]

  - CVE-2020-16593 [informational]

  - CVE-2020-35448 [informational]

  - CVE-2020-35496 [informational]

  - CVE-2020-35493 [informational]

  - CVE-2020-35494 [informational]

  - CVE-2019-1010204 [informational]

  - CVE-2019-9073 [informational]

  - CVE-2020-16592 [informational]

  - CVE-2020-16599 [informational]

  - CVE-2018-9138 [informational]

  - CVE-2021-3549 [informational]

  - CVE-2020-16590 [informational]

  - CVE-2023-1972 [informational]

  - CVE-2020-16591 [informational]

  - CVE-2021-46195 [informational]

  - CVE-2021-46174 [informational]

  - CVE-2020-35342 [informational]

  - CVE-2021-32256 [informational]

  - CVE-2020-19726 [informational]

  - CVE-2018-1000876 [informational]

  - CVE-2022-48065 [informational]

  - CVE-2022-48064 [informational]

  - CVE-2022-45703 [informational]

  - CVE-2023-1579 [informational]

  - CVE-2022-44840 [informational]

  - CVE-2022-48063 [informational]

  - CVE-2022-47695 [informational]

  - CVE-2022-4285 [informational]

  - CVE-2022-47673 [informational]

  - CVE-2022-47696 [informational]

  - CVE-2022-47008 [informational]

  - CVE-2022-47010 [informational]

  - CVE-2022-47011 [informational]

  - CVE-2022-47007 [informational]

  - CVE-2023-25585 [informational]

  - CVE-2023-25588 [informational]

  - CVE-2022-35205 [informational]

  - CVE-2023-25584 [informational]

  - CVE-2023-25586 [informational]

  - CVE-2022-38533 [informational]

  - CVE-2022-35206 [informational]

  - CVE-2020-21490 [informational]

  - CVE-2021-20197 [informational]

  - CVE-2020-19724 [informational]

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Upgrade binutils (currently 2.31.1-16) to a patched release (see per-CVE fixes) — one upgrade clears these 89 known CVE(s).



### [informational] binutils-common 2.31.1-16 — 89 known CVEs (dependency)


- **ID:** ac39325701de

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 89 known CVE(s) that trivy/grype report for the dependency binutils-common 2.31.1-16: 89 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (89):

  - CVE-2018-12698 [informational]

  - CVE-2018-12697 [informational]

  - CVE-2018-12699 [informational]

  - CVE-2021-20294 [informational]

  - CVE-2018-12934 [informational]

  - CVE-2019-17450 [informational]

  - CVE-2018-20712 [informational]

  - CVE-2019-1010180 [informational]

  - CVE-2018-18483 [informational]

  - CVE-2019-17451 [informational]

  - CVE-2019-14250 [informational]

  - CVE-2018-18605 [informational]

  - CVE-2018-18606 [informational]

  - CVE-2018-18607 [informational]

  - CVE-2018-20651 [informational]

  - CVE-2018-19932 [informational]

  - CVE-2019-9077 [informational]

  - CVE-2018-20671 [informational]

  - CVE-2021-3530 [informational]

  - CVE-2018-18484 [informational]

  - CVE-2018-17794 [informational]

  - CVE-2018-18309 [informational]

  - CVE-2018-20002 [informational]

  - CVE-2019-12972 [informational]

  - CVE-2018-20623 [informational]

  - CVE-2019-9071 [informational]

  - CVE-2018-18700 [informational]

  - CVE-2018-18701 [informational]

  - CVE-2019-9075 [informational]

  - CVE-2019-9070 [informational]

  - CVE-2018-20673 [informational]

  - CVE-2018-19931 [informational]

  - CVE-2021-3826 [informational]

  - CVE-2019-9074 [informational]

  - CVE-2019-14444 [informational]

  - CVE-2021-45078 [informational]

  - CVE-2017-13716 [informational]

  - CVE-2018-17360 [informational]

  - CVE-2018-17358 [informational]

  - CVE-2018-17985 [informational]

  - CVE-2018-17359 [informational]

  - CVE-2021-20284 [informational]

  - CVE-2018-9996 [informational]

  - CVE-2020-35507 [informational]

  - CVE-2020-35495 [informational]

  - CVE-2020-16593 [informational]

  - CVE-2020-35448 [informational]

  - CVE-2020-35496 [informational]

  - CVE-2020-35493 [informational]

  - CVE-2020-35494 [informational]

  - CVE-2019-1010204 [informational]

  - CVE-2019-9073 [informational]

  - CVE-2020-16592 [informational]

  - CVE-2020-16599 [informational]

  - CVE-2018-9138 [informational]

  - CVE-2021-3549 [informational]

  - CVE-2020-16590 [informational]

  - CVE-2023-1972 [informational]

  - CVE-2020-16591 [informational]

  - CVE-2021-46195 [informational]

  - CVE-2021-46174 [informational]

  - CVE-2020-35342 [informational]

  - CVE-2021-32256 [informational]

  - CVE-2020-19726 [informational]

  - CVE-2018-1000876 [informational]

  - CVE-2022-48065 [informational]

  - CVE-2022-48064 [informational]

  - CVE-2022-45703 [informational]

  - CVE-2023-1579 [informational]

  - CVE-2022-44840 [informational]

  - CVE-2022-48063 [informational]

  - CVE-2022-47695 [informational]

  - CVE-2022-4285 [informational]

  - CVE-2022-47673 [informational]

  - CVE-2022-47696 [informational]

  - CVE-2022-47008 [informational]

  - CVE-2022-47010 [informational]

  - CVE-2022-47011 [informational]

  - CVE-2022-47007 [informational]

  - CVE-2023-25585 [informational]

  - CVE-2023-25588 [informational]

  - CVE-2022-35205 [informational]

  - CVE-2023-25584 [informational]

  - CVE-2023-25586 [informational]

  - CVE-2022-38533 [informational]

  - CVE-2022-35206 [informational]

  - CVE-2020-21490 [informational]

  - CVE-2021-20197 [informational]

  - CVE-2020-19724 [informational]

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Upgrade binutils-common (currently 2.31.1-16) to a patched release (see per-CVE fixes) — one upgrade clears these 89 known CVE(s).



### [informational] binutils-x86-64-linux-gnu 2.31.1-16 — 89 known CVEs (dependency)


- **ID:** bcfc2e3c363f

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 89 known CVE(s) that trivy/grype report for the dependency binutils-x86-64-linux-gnu 2.31.1-16: 89 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (89):

  - CVE-2018-12698 [informational]

  - CVE-2018-12697 [informational]

  - CVE-2018-12699 [informational]

  - CVE-2021-20294 [informational]

  - CVE-2018-12934 [informational]

  - CVE-2019-17450 [informational]

  - CVE-2018-20712 [informational]

  - CVE-2019-1010180 [informational]

  - CVE-2018-18483 [informational]

  - CVE-2019-17451 [informational]

  - CVE-2019-14250 [informational]

  - CVE-2018-18605 [informational]

  - CVE-2018-18606 [informational]

  - CVE-2018-18607 [informational]

  - CVE-2018-20651 [informational]

  - CVE-2018-19932 [informational]

  - CVE-2019-9077 [informational]

  - CVE-2018-20671 [informational]

  - CVE-2021-3530 [informational]

  - CVE-2018-18484 [informational]

  - CVE-2018-17794 [informational]

  - CVE-2018-18309 [informational]

  - CVE-2018-20002 [informational]

  - CVE-2019-12972 [informational]

  - CVE-2018-20623 [informational]

  - CVE-2019-9071 [informational]

  - CVE-2018-18700 [informational]

  - CVE-2018-18701 [informational]

  - CVE-2019-9075 [informational]

  - CVE-2019-9070 [informational]

  - CVE-2018-20673 [informational]

  - CVE-2018-19931 [informational]

  - CVE-2021-3826 [informational]

  - CVE-2019-9074 [informational]

  - CVE-2019-14444 [informational]

  - CVE-2021-45078 [informational]

  - CVE-2017-13716 [informational]

  - CVE-2018-17360 [informational]

  - CVE-2018-17358 [informational]

  - CVE-2018-17985 [informational]

  - CVE-2018-17359 [informational]

  - CVE-2021-20284 [informational]

  - CVE-2018-9996 [informational]

  - CVE-2020-35507 [informational]

  - CVE-2020-35495 [informational]

  - CVE-2020-16593 [informational]

  - CVE-2020-35448 [informational]

  - CVE-2020-35496 [informational]

  - CVE-2020-35493 [informational]

  - CVE-2020-35494 [informational]

  - CVE-2019-1010204 [informational]

  - CVE-2019-9073 [informational]

  - CVE-2020-16592 [informational]

  - CVE-2020-16599 [informational]

  - CVE-2018-9138 [informational]

  - CVE-2021-3549 [informational]

  - CVE-2020-16590 [informational]

  - CVE-2023-1972 [informational]

  - CVE-2020-16591 [informational]

  - CVE-2021-46195 [informational]

  - CVE-2021-46174 [informational]

  - CVE-2020-35342 [informational]

  - CVE-2021-32256 [informational]

  - CVE-2020-19726 [informational]

  - CVE-2018-1000876 [informational]

  - CVE-2022-48065 [informational]

  - CVE-2022-48064 [informational]

  - CVE-2022-45703 [informational]

  - CVE-2023-1579 [informational]

  - CVE-2022-44840 [informational]

  - CVE-2022-48063 [informational]

  - CVE-2022-47695 [informational]

  - CVE-2022-4285 [informational]

  - CVE-2022-47673 [informational]

  - CVE-2022-47696 [informational]

  - CVE-2022-47008 [informational]

  - CVE-2022-47010 [informational]

  - CVE-2022-47011 [informational]

  - CVE-2022-47007 [informational]

  - CVE-2023-25585 [informational]

  - CVE-2023-25588 [informational]

  - CVE-2022-35205 [informational]

  - CVE-2023-25584 [informational]

  - CVE-2023-25586 [informational]

  - CVE-2022-38533 [informational]

  - CVE-2022-35206 [informational]

  - CVE-2020-21490 [informational]

  - CVE-2021-20197 [informational]

  - CVE-2020-19724 [informational]

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Upgrade binutils-x86-64-linux-gnu (currently 2.31.1-16) to a patched release (see per-CVE fixes) — one upgrade clears these 89 known CVE(s).



### [informational] libbinutils 2.31.1-16 — 89 known CVEs (dependency)


- **ID:** 8da3eb3ee6a6

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 89 known CVE(s) that trivy/grype report for the dependency libbinutils 2.31.1-16: 89 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (89):

  - CVE-2018-12698 [informational]

  - CVE-2018-12697 [informational]

  - CVE-2018-12699 [informational]

  - CVE-2021-20294 [informational]

  - CVE-2018-12934 [informational]

  - CVE-2019-17450 [informational]

  - CVE-2018-20712 [informational]

  - CVE-2019-1010180 [informational]

  - CVE-2018-18483 [informational]

  - CVE-2019-17451 [informational]

  - CVE-2019-14250 [informational]

  - CVE-2018-18605 [informational]

  - CVE-2018-18606 [informational]

  - CVE-2018-18607 [informational]

  - CVE-2018-20651 [informational]

  - CVE-2018-19932 [informational]

  - CVE-2019-9077 [informational]

  - CVE-2018-20671 [informational]

  - CVE-2021-3530 [informational]

  - CVE-2018-18484 [informational]

  - CVE-2018-17794 [informational]

  - CVE-2018-18309 [informational]

  - CVE-2018-20002 [informational]

  - CVE-2019-12972 [informational]

  - CVE-2018-20623 [informational]

  - CVE-2019-9071 [informational]

  - CVE-2018-18700 [informational]

  - CVE-2018-18701 [informational]

  - CVE-2019-9075 [informational]

  - CVE-2019-9070 [informational]

  - CVE-2018-20673 [informational]

  - CVE-2018-19931 [informational]

  - CVE-2021-3826 [informational]

  - CVE-2019-9074 [informational]

  - CVE-2019-14444 [informational]

  - CVE-2021-45078 [informational]

  - CVE-2017-13716 [informational]

  - CVE-2018-17360 [informational]

  - CVE-2018-17358 [informational]

  - CVE-2018-17985 [informational]

  - CVE-2018-17359 [informational]

  - CVE-2021-20284 [informational]

  - CVE-2018-9996 [informational]

  - CVE-2020-35507 [informational]

  - CVE-2020-35495 [informational]

  - CVE-2020-16593 [informational]

  - CVE-2020-35448 [informational]

  - CVE-2020-35496 [informational]

  - CVE-2020-35493 [informational]

  - CVE-2020-35494 [informational]

  - CVE-2019-1010204 [informational]

  - CVE-2019-9073 [informational]

  - CVE-2020-16592 [informational]

  - CVE-2020-16599 [informational]

  - CVE-2018-9138 [informational]

  - CVE-2021-3549 [informational]

  - CVE-2020-16590 [informational]

  - CVE-2023-1972 [informational]

  - CVE-2020-16591 [informational]

  - CVE-2021-46195 [informational]

  - CVE-2021-46174 [informational]

  - CVE-2020-35342 [informational]

  - CVE-2021-32256 [informational]

  - CVE-2020-19726 [informational]

  - CVE-2018-1000876 [informational]

  - CVE-2022-48065 [informational]

  - CVE-2022-48064 [informational]

  - CVE-2022-45703 [informational]

  - CVE-2023-1579 [informational]

  - CVE-2022-44840 [informational]

  - CVE-2022-48063 [informational]

  - CVE-2022-47695 [informational]

  - CVE-2022-4285 [informational]

  - CVE-2022-47673 [informational]

  - CVE-2022-47696 [informational]

  - CVE-2022-47008 [informational]

  - CVE-2022-47010 [informational]

  - CVE-2022-47011 [informational]

  - CVE-2022-47007 [informational]

  - CVE-2023-25585 [informational]

  - CVE-2023-25588 [informational]

  - CVE-2022-35205 [informational]

  - CVE-2023-25584 [informational]

  - CVE-2023-25586 [informational]

  - CVE-2022-38533 [informational]

  - CVE-2022-35206 [informational]

  - CVE-2020-21490 [informational]

  - CVE-2021-20197 [informational]

  - CVE-2020-19724 [informational]

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Upgrade libbinutils (currently 2.31.1-16) to a patched release (see per-CVE fixes) — one upgrade clears these 89 known CVE(s).



### [informational] libpng-dev 1.6.36-6 — 4 known CVEs (dependency)


- **ID:** 517fc4313526

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libpng-dev 1.6.36-6: 4 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2018-14550 [informational]

  - CVE-2018-14048 [informational]

  - CVE-2019-6129 [informational]

  - CVE-2021-4214 [informational]

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Upgrade libpng-dev (currently 1.6.36-6) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [informational] libpng16-16 1.6.36-6 — 4 known CVEs (dependency)


- **ID:** 60f23c66bbf6

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency libpng16-16 1.6.36-6: 4 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2018-14550 [informational]

  - CVE-2018-14048 [informational]

  - CVE-2019-6129 [informational]

  - CVE-2021-4214 [informational]

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Upgrade libpng16-16 (currently 1.6.36-6) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



### [informational] patch 2.7.6-3+deb10u1 — 4 known CVEs (dependency)


- **ID:** fe7cce432a8d

- **Severity:** informational

- **Confidence:** 0.90

- **Status:** candidate

- **Source:** cve-rollup

- **Location:** image:node:14

- **Description:** drag0n grouped 4 known CVE(s) that trivy/grype report for the dependency patch 2.7.6-3+deb10u1: 4 informational. This is ONE vulnerable dependency expanded to its CVE list — upgrading the package clears them together.

- **Known CVEs for this version** (4):

  - CVE-2018-6951 [informational]

  - CVE-2018-6952 [informational]

  - CVE-2010-4651 [informational]

  - CVE-2021-45261 [informational]

- **Impact:** Informational only; no direct security impact, provided for awareness.

- **Remediation:** Upgrade patch (currently 2.7.6-3+deb10u1) to a patched release (see per-CVE fixes) — one upgrade clears these 4 known CVE(s).



## Artifacts & Sensitivity Notice


Full PoC scripts, raw exploit request/response bodies, and raw tool output are stored under ``drag0n_run_artifacts/<run_id>/`` and are **NOT included inline** in this report — they can be sensitive. The exploit audit log is append-only, mode ``0600``, and git-ignored.


Artifacts directory: ``drag0n_run_artifacts/node14-img``


_Generated by drag0n 0.0.1_
