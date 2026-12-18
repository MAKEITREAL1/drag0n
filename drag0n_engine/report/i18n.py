"""U4: per-language presentation strings for the report.

ONE fact model (model.py) is rendered through these strings into English or
Arabic. English values are byte-for-byte the strings the report always used, so
the English report is unchanged. Arabic values are a first-draft MSA projection.

TRANSLATION POLICY (deliberate):
  * Technical identifiers are NEVER here — CVE/CWE ids, rule ids, tool names,
    URLs, HTTP methods, finding ids, payloads, numbers, and tool-provided
    remediation live in the facts and render verbatim in every language.
  * Here we translate only: section headings, field labels, the severity /
    status / verdict / mode words, our generated fallback remediation, and
    boilerplate. Vulnerability titles stay verbatim (they are tool output).

>>> ARABIC REVIEW NEEDED: the "ar" strings below are a first draft in Modern
    Standard Arabic. They are isolated here on purpose — edit wording freely
    without touching any logic. A native speaker (you) should review before
    release, especially the remediation sentences.
"""
from __future__ import annotations

# Text direction per language — used by the HTML renderer (U4b) for dir=/lang=.
DIRECTION = {"en": "ltr", "ar": "rtl"}

# Closed-enum display words. English maps to the raw key (byte-identity); Arabic
# maps to a word. Render falls back to the raw key for any unmapped value.
SEVERITY_AR = {
    "critical": "حرجة", "high": "عالية", "medium": "متوسطة",
    "low": "منخفضة", "informational": "معلوماتية",
}
STATUS_AR = {
    "candidate": "مرشّحة", "validated": "مؤكَّدة", "killed": "مستبعَدة",
    "downgraded": "مخفَّضة", "chain_required": "تتطلب سلسلة",
}
VERDICT_AR = {
    "true_positive": "إيجابية صحيحة", "false_positive": "إيجابية خاطئة",
    "uncertain": "غير مؤكَّدة", "invalid": "غير صالحة",
    "confirmed": "مؤكَّد", "not_confirmed": "غير مؤكَّد", "inconclusive": "غير حاسم",
}
MODE_AR = {
    "active": "نشط", "passive": "سلبي", "off": "معطّل",
    "report_only": "إبلاغ فقط", "dry_run": "تشغيل تجريبي",
}

# All fixed labels / headings / boilerplate. EN = the report's exact literals.
L = {
    "en": {
        "report_title": "drag0n Scan Report",
        "no_findings": "_No findings._",
        "engagement": "Engagement",
        "targets": "Target(s)",
        "na": "N/A",
        "repo_paths": "Repo paths",
        "images": "Images",
        "run_id": "Run ID",
        "timestamp": "Timestamp",
        "scan_tools": "Scan modes/tools",
        "exec_summary": "Executive Summary",
        "total_findings": "Total findings",
        "th_severity": "Severity",
        "th_count": "Count",
        "th_rule": "Rule",
        "total": "Total",
        "severity_note": "Severities are each scanning tool's own rating, not a drag0n judgement. Configuration/hardening findings carry the scanner's hardening rating — a best-practice recommendation, not a confirmed exploitable vulnerability. Only findings with status \"validated\" have a reproducible, drag0n-confirmed proof.",
        "findings_overview": "Overview by rule",
        "confidence_note": "Per-finding confidence reflects the detecting tool's own rating or reliability for that check, not a drag0n per-finding computation.",
        "llm_verified": "LLM-verified findings",
        "needs_human_review": "Needs human review",
        "priority": "Priority",
        "kev_summary": "actively exploited in the wild (CISA KEV) — patch these first",
        "epss_summary": "with high exploitation probability (EPSS ≥ 0.5)",
        "kev_flag": "Known exploited (CISA KEV)",
        "epss_label": "EPSS (exploitation probability)",
        "findings": "Findings",
        "findings_preamble": "Sorted critical → informational. PoC/request bodies are sensitive and are NOT included inline; full PoC scripts and raw tool output live in ``drag0n_run_artifacts/<run_id>/`` (see footer).",
        "f_id": "ID",
        "f_severity": "Severity",
        "f_confidence": "Confidence",
        "f_status": "Status",
        "f_source": "Source",
        "f_rule": "Rule",
        "f_cwe_cve": "CWE/CVE",
        "f_location": "Location",
        "f_affected": "Affected locations",
        "f_response": "Response",
        "f_poc": "PoC",
        "poc_redacted": "`[REDACTED]`",
        "f_remediation": "Remediation",
        "f_verification": "Verification",
        "verification_detail": "confidence {c}, model {m}",
        "needs_human_review_inline": "⚠ Needs human review",
        "f_exploitation": "Exploitation",
        "mode": "mode",
        "f_proof": "Proof",
        "expl_summary": "Exploitation Summary",
        "total_actions": "Total actions",
        "allowed": "Allowed",
        "blocked": "Blocked",
        "executed": "Executed",
        "duplicates": "Duplicates",
        "stopped": "Stopped",
        "artifacts_heading": "Artifacts & Sensitivity Notice",
        "artifacts_body": "Full PoC scripts, raw exploit request/response bodies, and raw tool output are stored under ``drag0n_run_artifacts/<run_id>/`` and are **NOT included inline** in this report — they can be sensitive. The exploit audit log is append-only, mode ``0600``, and git-ignored.",
        "artifacts_dir": "Artifacts directory",
        "generated_by": "_Generated by drag0n {version}_",
        "scope_methodology": "Scope & Methodology",
        "scan_coverage": "Scan coverage",
        "coverage_ran": "Scanners that ran",
        "coverage_complete": "All planned scanners for this run completed.",
        "coverage_complete_reduced": "All planned scanners ran, but coverage was reduced on some hosts (see below).",
        "coverage_incomplete": "Incomplete coverage — the following scanner(s) did not run, so their results are MISSING from this report. In the areas those scanners cover, absence of findings means untested, not clean:",
        "access_interference": "Access interference — the following host(s) blocked or rate-limited the scanner during this run, so their coverage is INCOMPLETE:",
        "access_interference_note": "The target's firewall or rate-limiter returned block/challenge responses instead of normal content, so version headers and services for these hosts may be hidden — a service whose version correlated to CVEs in an unblocked scan can simply vanish here. This is itself a result — a control is active — not evidence the host is clean. Re-test after coordinating an allowlist for the testing source, or by throttling and spacing out requests; drag0n can label its probes with an identifying User-Agent or header (--scan-ua / --scan-header) for an authorized client to allowlist — it identifies the scan, it does not bypass the control. Do not read the reduced findings as a safer target.",
        "correlation_gap": "Version→CVE correlation gap — the offline version→CVE step did not complete for the following, so KNOWN CVEs for these versions (including any actively-exploited KEV) are NOT in this report. This is a tooling gap, not a clean result:",
        "correlation_gap_note": "Correlation runs offline against the local CVE database and never touches the target, so this is unaffected by the network path or a VPN — it is a local timeout or tool error. A disclosed version whose CVEs could not be computed this run shows no CVE findings and may drop out of the severity counts and the 'Fix first' plan: absence here means uncorrelated, not fixed. Re-run correlation (it is offline and idempotent) or raise grype's timeout, and treat the affected versions as still carrying their known CVEs until a clean correlation run confirms otherwise.",
        "f_description": "Description",
        "rollup_cves_label": "Known CVEs for this version",
        "remediation_plan": "Fix first — prioritized remediation",
        "remediation_plan_note": "Ordered by what to do first: drag0n-confirmed (validated) issues, then actively-exploited (CISA KEV), then severity and exploitation probability. Each item is one fix; a version upgrade clears all of that version's CVEs at once. This ranks the fixes; it does not re-rate severity.",
        "rem_validated": "validated",
        "rem_clears": "clears",
        "rem_affects": "affects",
        "f_impact": "Impact",
        "f_steps": "Steps to Reproduce",
        "f_references": "References",
        "f_cvss": "CVSS",
        "steps_artifacts": "Full proof-of-concept retained in ``drag0n_run_artifacts/{run_id}/`` (redacted inline).",
    },
    "ar": {
        "report_title": "تقرير فحص drag0n",
        "no_findings": "_لا توجد نتائج._",
        "engagement": "المهمة",
        "targets": "الأهداف",
        "na": "غير متوفر",
        "repo_paths": "مسارات المستودع",
        "images": "صور الحاويات",
        "run_id": "معرّف التشغيل",
        "timestamp": "الطابع الزمني",
        "scan_tools": "أوضاع/أدوات الفحص",
        "exec_summary": "الملخّص التنفيذي",
        "total_findings": "إجمالي النتائج",
        "th_severity": "الخطورة",
        "th_count": "العدد",
        "th_rule": "القاعدة",
        "total": "الإجمالي",
        "severity_note": "تُمثّل درجات الخطورة تقييم كل أداة فحص وليست حكماً من drag0n. نتائج الإعداد/التحصين تحمل تقييم الأداة للتحصين — وهي توصية بأفضل الممارسات لا ثغرة مؤكّدة قابلة للاستغلال. وحدها النتائج التي حالتها \"مؤكَّدة\" تملك إثباتاً قابلاً لإعادة الإنتاج مؤكَّداً من drag0n.",
        "findings_overview": "نظرة عامة حسب القاعدة",
        "confidence_note": "تُعبّر درجة الثقة لكل نتيجة عن تقييم الأداة المكتشِفة أو موثوقيتها لذلك الفحص، وليست حساباً من drag0n لكل نتيجة.",
        "llm_verified": "النتائج المُحقَّقة بالنموذج",
        "needs_human_review": "تتطلب مراجعة بشرية",
        "priority": "الأولوية",
        "kev_summary": "مُستغَلّة فعلياً في الواقع (CISA KEV) — عالِجها أولاً",
        "epss_summary": "ذات احتمال استغلال مرتفع (EPSS ≥ 0.5)",
        "kev_flag": "مُستغَلّة فعلياً (CISA KEV)",
        "epss_label": "EPSS (احتمال الاستغلال)",
        "findings": "النتائج",
        "findings_preamble": "مرتّبة من الحرجة إلى المعلوماتية. أجسام إثبات المفهوم والطلبات حسّاسة ولا تُدرَج هنا مباشرةً؛ تُحفظ نصوص إثبات المفهوم الكاملة ومخرجات الأدوات الخام في ``drag0n_run_artifacts/<run_id>/`` (انظر التذييل).",
        "f_id": "المعرّف",
        "f_severity": "الخطورة",
        "f_confidence": "مستوى الثقة",
        "f_status": "الحالة",
        "f_source": "المصدر",
        "f_rule": "القاعدة",
        "f_cwe_cve": "CWE/CVE",
        "f_location": "الموقع",
        "f_affected": "المواقع المتأثّرة",
        "f_response": "الاستجابة",
        "f_poc": "إثبات المفهوم",
        "poc_redacted": "`[محجوب]`",
        "f_remediation": "المعالجة",
        "f_verification": "التحقّق",
        "verification_detail": "الثقة {c}، النموذج {m}",
        "needs_human_review_inline": "⚠ تتطلب مراجعة بشرية",
        "f_exploitation": "الاستغلال",
        "mode": "الوضع",
        "f_proof": "الإثبات",
        "expl_summary": "ملخّص الاستغلال",
        "total_actions": "إجمالي الإجراءات",
        "allowed": "المسموح بها",
        "blocked": "المحظورة",
        "executed": "المنفَّذة",
        "duplicates": "المكرّرة",
        "stopped": "توقّف",
        "artifacts_heading": "المخرجات وإشعار الحسّاسية",
        "artifacts_body": "تُحفظ نصوص إثبات المفهوم الكاملة وأجسام طلبات/استجابات الاستغلال الخام ومخرجات الأدوات الخام في ``drag0n_run_artifacts/<run_id>/`` ولا تُدرَج مباشرةً في هذا التقرير — فقد تكون حسّاسة. سجلّ تدقيق الاستغلال للإلحاق فقط، بصلاحيات ``0600``، ومستبعَد من git.",
        "artifacts_dir": "دليل المخرجات",
        "generated_by": "_أُنشئ بواسطة drag0n {version}_",
        "scope_methodology": "النطاق والمنهجية",
        "scan_coverage": "تغطية الفحص",
        "coverage_ran": "الأدوات التي نُفِّذت",
        "coverage_complete": "اكتملت جميع أدوات الفحص المخطّطة لهذا التشغيل.",
        "coverage_complete_reduced": "عمِلت جميع أدوات الفحص المخطّطة، لكنّ التغطية انخفضت على بعض المضيفات (انظر أدناه).",
        "coverage_incomplete": "تغطية غير مكتملة — لم تُنفَّذ الأداة/الأدوات التالية، لذا فإنّ نتائجها غير موجودة في هذا التقرير. في المجالات التي تغطّيها هذه الأدوات، فإنّ غياب النتائج يعني عدم الاختبار، لا الخلوّ من الثغرات:",
        "access_interference": "تداخل في الوصول — قامت المضيفات التالية بحظر الأداة أو تقييد معدّل طلباتها أثناء هذا الفحص، لذا فإنّ تغطيتها غير مكتملة:",
        "access_interference_note": "أعاد جدار الحماية أو مُقيِّد المعدّل لدى الهدف صفحات حظر أو تحدٍّ بدل المحتوى الطبيعي، لذا قد تكون ترويسات الإصدار والخدمات لهذه المضيفات مخفيّة — فقد تختفي هنا خدمةٌ ارتبط إصدارها بثغرات CVE في فحصٍ غير محجوب. هذا بحدّ ذاته نتيجة — فهناك ضابط أمني فعّال — وليس دليلًا على خلوّ المضيف من الثغرات. أعِد الاختبار بعد تنسيق إدراج مصدر الاختبار في القائمة المسموح بها، أو عبر تقليل المعدّل وتباعد الطلبات؛ ويمكن لـ drag0n وسم طلباته بترويسة User-Agent أو ترويسة معرِّفة (‎--scan-ua / --scan-header) ليُدرِجها العميل المُصرَّح في القائمة المسموح بها — فهي تُعرِّف الفحص ولا تتجاوز الضابط الأمني. ولا تَعُدَّ قِلّة النتائج دليلًا على هدف أكثر أمانًا.",
        "correlation_gap": "فجوة في ربط الإصدار بثغرات CVE — لم تكتمل خطوة ربط الإصدار بثغرات CVE (غير المتّصلة) للعناصر التالية، لذا فإنّ ثغرات CVE المعروفة لهذه الإصدارات (بما فيها أيّ ثغرة مُستغَلّة فعليًّا ضمن KEV) غير موجودة في هذا التقرير. هذه فجوة في الأداة وليست نتيجةً نظيفة:",
        "correlation_gap_note": "يعمل الربط دون اتصال مقابل قاعدة بيانات الثغرات المحلّية ولا يتّصل بالهدف إطلاقًا، لذا لا يتأثّر بمسار الشبكة أو بشبكة VPN — فهو إمّا انتهاء مهلة محلّي أو خطأ في الأداة. أيّ إصدارٍ مكشوف تعذّر حساب ثغراته في هذا التشغيل لن تظهر له نتائج CVE وقد يسقط من إحصاءات الخطورة ومن خطة «أصلِح أولًا»: فالغياب هنا يعني عدم الربط، لا الإصلاح. أعِد تشغيل الربط (فهو غير متّصل وقابل للتكرار دون أثر) أو ارفع مهلة grype، واعتبر الإصدارات المتأثّرة لا تزال تحمل ثغراتها المعروفة إلى أن يؤكّد تشغيل ربطٍ ناجح خلاف ذلك.",
        "f_description": "الوصف",
        "rollup_cves_label": "ثغرات CVE المعروفة لهذا الإصدار",
        "remediation_plan": "عالِج أولاً — خطة المعالجة بالأولوية",
        "remediation_plan_note": "مُرتَّبة حسب ما يُعالَج أولاً: ما أكّده drag0n (مؤكَّد)، ثمّ المُستغَلّ فعلياً (CISA KEV)، ثمّ الخطورة واحتمال الاستغلال. كلّ بند معالجةٌ واحدة؛ وترقية الإصدار تُعالِج كلّ ثغرات ذلك الإصدار دفعةً واحدة. هذا يرتّب المعالجات ولا يُعيد تقدير الخطورة.",
        "rem_validated": "مؤكَّدة",
        "rem_clears": "يُعالِج",
        "rem_affects": "يؤثّر في",
        "f_impact": "الأثر",
        "f_steps": "خطوات إعادة الإنتاج",
        "f_references": "المراجع",
        "f_cvss": "CVSS",
        "steps_artifacts": "يُحتفظ بإثبات المفهوم الكامل في ``drag0n_run_artifacts/{run_id}/`` (محجوب هنا).",
    },
}

# Generic risk framing by severity (shown as the finding's Impact). This is a
# severity-keyed statement, not a per-finding claim — honest, not invented.
IMPACT = {
    "en": {
        "critical": "A critical-severity issue that could allow full compromise of the affected system or data if exploited.",
        "high": "A high-severity issue that could lead to significant unauthorized access or data exposure if exploited.",
        "medium": "A medium-severity issue that could weaken the security posture or aid a larger attack.",
        "low": "A low-severity issue with limited direct impact; worth addressing as part of general hardening.",
        "informational": "Informational only; no direct security impact, provided for awareness.",
    },
    "ar": {
        "critical": "مشكلة بالغة الخطورة قد تتيح السيطرة الكاملة على النظام المتأثّر أو بياناته في حال استُغلّت.",
        "high": "مشكلة عالية الخطورة قد تؤدّي إلى وصول غير مصرَّح به أو كشف بيانات بشكل كبير في حال استُغلّت.",
        "medium": "مشكلة متوسطة الخطورة قد تُضعف الوضع الأمني أو تُسهم في هجوم أوسع.",
        "low": "مشكلة منخفضة الخطورة ذات أثر مباشر محدود؛ يُستحسن معالجتها ضمن التحسين العام.",
        "informational": "للعلم فقط؛ لا أثر أمني مباشر، مُدرجة للإحاطة.",
    },
}

# Impact for HARDENING findings (trivy misconfig / IaC posture): these are not,
# on their own, directly exploitable vulnerabilities, so they must NOT claim
# "unauthorized access / data exposure if exploited". Severity is the scanner's
# own hardening rating. (Arabic is first-draft MSA pending the operator review.)
IMPACT_HARDENING = {
    "en": {
        "critical": "A critical configuration/hardening gap that substantially weakens the system's security posture or defense-in-depth. Not, on its own, a directly exploitable vulnerability; severity reflects the scanner's hardening rating.",
        "high": "A configuration/hardening finding that weakens security posture or defense-in-depth (e.g. running as root, missing isolation or least-privilege). Not a directly exploitable vulnerability on its own; severity reflects the scanner's hardening rating.",
        "medium": "A configuration/hardening finding that weakens best-practice posture or could aid a larger attack. Not a directly exploitable vulnerability on its own.",
        "low": "A minor configuration or best-practice gap with limited direct impact; worth addressing as part of general hardening.",
        "informational": "Informational hardening note; no direct security impact, provided for awareness.",
    },
    "ar": {
        "critical": "فجوة إعداد/تحصين حرجة تُضعف بشكل كبير الوضع الأمني للنظام أو الدفاع المتعمّق. وهي ليست بحد ذاتها ثغرة قابلة للاستغلال المباشر؛ وتعكس الخطورة تقييم أداة الفحص للتحصين.",
        "high": "نتيجة إعداد/تحصين تُضعف الوضع الأمني أو الدفاع المتعمّق (مثل التشغيل بصلاحيات الجذر أو غياب العزل أو مبدأ الحد الأدنى من الامتيازات). وهي ليست بحد ذاتها ثغرة قابلة للاستغلال المباشر؛ وتعكس الخطورة تقييم أداة الفحص للتحصين.",
        "medium": "نتيجة إعداد/تحصين تُضعف الالتزام بأفضل الممارسات أو قد تُسهم في هجوم أوسع. وليست بحد ذاتها ثغرة قابلة للاستغلال المباشر.",
        "low": "فجوة إعداد أو ممارسة مثلى طفيفة ذات أثر مباشر محدود؛ يُستحسن معالجتها ضمن التحسين العام.",
        "informational": "ملاحظة تحصين للعلم فقط؛ لا أثر أمني مباشر، مُدرجة للإحاطة.",
    },
}

# Scope & Methodology boilerplate (describes drag0n's actual pipeline). {tools}
# is filled with the run's tool list.
METHODOLOGY = {
    "en": "This assessment was produced by drag0n's deterministic pipeline: reconnaissance and asset discovery, finding ranking, targeted hunting, and — where authorized — scope-gated exploit confirmation. All target traffic is routed through a scope-enforcing proxy; a finding is marked validated only when a real, reproducible proof was obtained. Tools used in this run: {tools}.",
    "ar": "أُنتج هذا التقييم عبر خطّ معالجة drag0n الحتمي: الاستطلاع واكتشاف الأصول، ترتيب النتائج، الاستهداف الموجَّه، و—عند التصريح—تأكيد الاستغلال ضمن النطاق. تُوجَّه كل حركة المرور نحو الهدف عبر وكيل يفرض النطاق؛ ولا تُعَدّ النتيجة مؤكَّدة إلا عند الحصول على إثبات حقيقي قابل لإعادة الإنتاج. الأدوات المستخدمة في هذا التشغيل: {tools}.",
}

# Per-technique "how these were found" notes, appended to the methodology
# section ONLY when a finding of that kind is present in the report. Each keeps
# the honest-verification framing legible: version-CVE and subdomain findings
# are leads, not confirmed exploitable vulnerabilities.
HOW_FOUND = {
    "version-cve": {
        "en": "**Version-based CVE matches.** Some findings were produced by matching a product version the target disclosed (Server header, technology fingerprint, or error-page banner) against a local vulnerability database. These are **candidate** findings: a version match means the target *may* be affected, but applicability is configuration-dependent and no exploitation was attempted. Treat each as a lead to verify against the specific deployment, not as a confirmed vulnerability.",
        "ar": "**مطابقات CVE المبنية على الإصدار.** نُتجت بعض النتائج عن مطابقة إصدار منتج أفصح عنه الهدف (ترويسة Server، أو بصمة التقنية، أو شعار صفحة الخطأ) مع قاعدة بيانات ثغرات محلية. هذه نتائج **مرشّحة**: تطابق الإصدار يعني أن الهدف *قد* يكون متأثراً، لكن قابلية الانطباق تعتمد على الإعداد ولم تُجرَ أي محاولة استغلال. تُعامَل كل منها كدليل يجب التحقق منه على النشر المحدد، لا كثغرة مؤكَّدة.",
    },
    "subdomain": {
        "en": "**Subdomain discovery.** The probe set was expanded with subdomains discovered passively (DNS resolution of common names and, when online, certificate-transparency records). Only hosts that resolved **and** fell within the authorized scope were probed; no speculative or out-of-scope host was contacted.",
        "ar": "**اكتشاف النطاقات الفرعية.** وُسِّعت مجموعة الفحص بنطاقات فرعية اكتُشفت بشكل سلبي (تحليل DNS للأسماء الشائعة، وعند الاتصال سجلات شفافية الشهادات). لم تُفحَص إلا المضيفات التي تم تحليلها **و** تقع ضمن النطاق المصرَّح به؛ ولم يُتَّصل بأي مضيف تخميني أو خارج النطاق.",
    },
}

# >>> KEEP-ENGLISH GLOSSARY — terms that stay in English even in the Arabic
# report (drag0n never translates these). This is the authoritative list and is
# YOURS to curate: add any term Yemeni students expect to read in English.
# (Identifiers like CVE/CWE ids, tool names, and URLs are already always verbatim
# via the facts; this set is for terms that appear inside translated PROSE.)
KEEP_ENGLISH = {
    "Cyber Security", "Cybersecurity", "Cross-Site Scripting", "XSS",
    "SQL Injection", "SQLi", "payload", "proxy", "exploit", "shell",
    "CVSS", "CVE", "CWE", "CAPEC", "firewall", "endpoint", "token",
    "SSRF", "CSRF", "RCE", "LFI", "XXE",
}

# Generated fallback remediation (used only when a finding carries no
# tool-provided remediation). EN = the report's exact catalog.
_REM_EN_FALLBACKS = {
    "nuclei": {
        "critical": "Apply the vendor patch or fix referenced in the nuclei template; if no patch exists yet, restrict network access to the affected endpoint.",
        "high": "Apply the vendor patch or fix referenced in the nuclei template; restrict network access to the affected endpoint if patching is not immediately possible.",
        "medium": "Apply the vendor patch or fix referenced in the nuclei template when practical; review and harden the affected configuration.",
        "low": "Review the nuclei finding and apply hardening where practical; monitor for a vendor patch.",
        "informational": "Review the disclosed information; harden the configuration to limit exposure.",
    },
    "semgrep": {
        "critical": "Review the flagged code path; validate/sanitize all user-controlled input and use parameterized queries or safe APIs.",
        "high": "Review the flagged code path; validate/sanitize all user-controlled input and use parameterized queries or safe APIs.",
        "medium": "Review the flagged code path and harden the affected logic; validate user-controlled input.",
        "low": "Review the flagged code path and apply hardening where practical.",
        "informational": "Review the flagged code pattern; no immediate action required.",
    },
    "vulnhuntr": {
        "critical": "Review the LLM-flagged code path; validate/sanitize all user-controlled input and use parameterized queries or safe APIs.",
        "high": "Review the LLM-flagged code path; validate/sanitize all user-controlled input and use parameterized queries or safe APIs.",
        "medium": "Review the LLM-flagged code path and harden the affected logic; validate user-controlled input.",
        "low": "Review the LLM-flagged pattern and apply hardening where practical.",
        "informational": "Review the LLM-flagged pattern; no immediate action required.",
    },
    "trivy": {
        "critical": "Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image and monitor for updates.",
        "high": "Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.",
        "medium": "Upgrade the affected package to the fixed version when practical.",
        "low": "Review the affected package; upgrade when a fix is available.",
        "informational": "Review the listed component; no immediate action required.",
    },
    "grype": {
        "critical": "Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image and monitor for updates.",
        "high": "Upgrade the affected package to the fixed version; if no fix is available, remove the package or pin the image.",
        "medium": "Upgrade the affected package to the fixed version when practical.",
        "low": "Review the affected package; upgrade when a fix is available.",
        "informational": "Review the listed component; no immediate action required.",
    },
    "syft": {
        "critical": "Review the listed component; remove unused dependencies and keep the rest patched.",
        "high": "Review the listed component; remove unused dependencies and keep the rest patched.",
        "medium": "Review the listed component; upgrade to a patched version when available.",
        "low": "Review the listed component; keep it patched.",
        "informational": "Review the listed component; no immediate action required.",
    },
    "naabu": {
        "critical": "Close unnecessary open ports; restrict access to required ports via firewall and keep services patched.",
        "high": "Close unnecessary open ports; restrict access to required ports via firewall and keep services patched.",
        "medium": "Close unnecessary open ports; restrict access to required ports via firewall.",
        "low": "Review open ports; close any that are not required.",
        "informational": "Review open ports; no immediate action required.",
    },
    "portscan": {
        "critical": "Close unnecessary open ports; restrict access to required ports via firewall and keep services patched.",
        "high": "Close unnecessary open ports; restrict access to required ports via firewall and keep services patched.",
        "medium": "Close unnecessary open ports; restrict access to required ports via firewall.",
        "low": "Review open ports; close any that are not required.",
        "informational": "Review open ports; no immediate action required.",
    },
    "error-disclosure": {
        "critical": "Disable debug/development mode on internet-facing hosts and return generic error pages; suppress stack traces, source, file paths and version banners; remove or restrict publicly exposed test/staging environments.",
        "high": "Disable debug/development mode on internet-facing hosts and return generic error pages; suppress stack traces, source, file paths and version banners; remove or restrict publicly exposed test/staging environments.",
        "medium": "Disable debug/development mode on internet-facing hosts and return generic error pages; suppress stack traces, source, file paths and version banners; remove or restrict publicly exposed test/staging environments.",
        "low": "Return generic error pages and suppress stack traces, source and version details; review why the debug page was reachable.",
        "informational": "Review the error output and suppress any stack traces, paths or version details.",
    },
    "origin-exposure": {
        "critical": "Firewall the origin server to accept connections only from the CDN's published IP ranges; remove origin IPs from public DNS/SPF/MX records and from non-proxied subdomains so the CDN/WAF cannot be bypassed.",
        "high": "Firewall the origin server to accept connections only from the CDN's published IP ranges; remove origin IPs from public DNS/SPF/MX records and from non-proxied subdomains so the CDN/WAF cannot be bypassed.",
        "medium": "Firewall the origin server to accept connections only from the CDN's published IP ranges; remove origin IPs from public DNS/SPF/MX records and from non-proxied subdomains so the CDN/WAF cannot be bypassed.",
        "low": "Restrict the origin to the CDN's IP ranges and avoid publishing origin IPs in DNS.",
        "informational": "Confirm the origin only accepts CDN traffic; port/TLS results on fronted hosts reflect the CDN edge, not the origin.",
    },
    "httpx": {
        "critical": "Review the exposed service; disable or restrict access to unnecessary services and keep software patched.",
        "high": "Review the exposed service; disable or restrict access to unnecessary services and keep software patched.",
        "medium": "Review the exposed service; harden its configuration and keep software patched.",
        "low": "Review the exposed service; keep software patched.",
        "informational": "Review the disclosed service information; no immediate action required.",
    },
    "email-dns": {
        "critical": "Fix the domain's mail authentication (SPF/DMARC) so forged mail claiming this domain is rejected.",
        "high": "Tighten SPF to -all/~all with only legitimate senders, and enforce DMARC (p=quarantine or p=reject), so spoofed mail is rejected.",
        "medium": "Define a clear SPF all mechanism and enforce a DMARC policy (p=quarantine or p=reject) so unauthenticated mail is rejected.",
        "low": "Raise the DMARC policy from p=none to p=quarantine or p=reject (after monitoring) so spoofed mail is acted on, not just logged.",
        "informational": "Verify SPF and DMARC are present and enforced; without an enforced DMARC policy the domain is easier to spoof.",
    },
    "exposed-files": {
        "critical": "Remove this file from the web root (or deny access to it) immediately, and rotate any credential it exposed — treat it as compromised.",
        "high": "Remove this file from the web root (or deny access to it), and rotate any credential it exposed — treat it as compromised.",
        "medium": "Remove this endpoint from the web root or restrict it to trusted networks; it should not be reachable anonymously.",
        "low": "Restrict or remove this endpoint; it should not be reachable by an anonymous visitor.",
        "informational": "Review why this path is served and restrict it if it is not meant to be public.",
    },
    "targeted-validation": {
        "critical": "This CVE was confirmed present on the host by its own template — apply the vendor patch immediately and restrict access until patched; the retained request/response reproduces it.",
        "high": "This CVE was confirmed present on the host by its own template — apply the vendor patch as soon as possible and restrict access until patched; the retained request/response reproduces it.",
        "medium": "This CVE was confirmed present on the host by its own template — apply the vendor patch when practical and harden the affected service.",
        "low": "Review the confirmed finding and apply the vendor patch where practical.",
        "informational": "Review which version-based candidates targeted validation confirmed, left as candidates, or could not test; an unconfirmed candidate is not cleared.",
    },
    "drag0n.operator": {
        "critical": "Review the exploited action; apply vendor patches and restrict network access to the affected system until patched.",
        "high": "Review the exploited action; apply vendor patches and restrict network access to the affected system.",
        "medium": "Review the exploited action; apply vendor patches and harden the affected system.",
        "low": "Review the exploited action and harden the affected system.",
        "informational": "Review the exploited action; no immediate action required.",
    },
}
_REM_EN_DEFAULT = {
    "critical": "Apply the vendor patch immediately; isolate or restrict access to the affected system until patched.",
    "high": "Apply the vendor patch as soon as possible; restrict access to the affected system.",
    "medium": "Apply the vendor patch when practical; review and harden the affected configuration.",
    "low": "Review the finding and apply hardening where practical; monitor for patches.",
    "informational": "Review the disclosed information; harden the configuration to limit exposure.",
}

# Arabic fallback remediation (DRAFT — review). Keyed identically to EN; many
# tools share wording, mirrored here. Package/port/service specifics kept short.
_REM_AR_PKG = {
    "critical": "رقِّ الحزمة المتأثّرة إلى الإصدار المُصحَّح؛ وإن لم يتوفّر إصلاح فأزِل الحزمة أو ثبِّت الصورة وراقِب التحديثات.",
    "high": "رقِّ الحزمة المتأثّرة إلى الإصدار المُصحَّح؛ وإن لم يتوفّر إصلاح فأزِل الحزمة أو ثبِّت الصورة.",
    "medium": "رقِّ الحزمة المتأثّرة إلى الإصدار المُصحَّح عند الإمكان.",
    "low": "راجِع الحزمة المتأثّرة ورقِّها عند توفّر إصلاح.",
    "informational": "راجِع المكوّن المذكور؛ لا يلزم إجراء فوري.",
}
_REM_AR_CODE = {
    "critical": "راجِع مسار الشِّفرة المُشار إليه؛ تحقّق من مدخلات المستخدم ونظِّفها واستخدم استعلامات مُعاملة أو واجهات آمنة.",
    "high": "راجِع مسار الشِّفرة المُشار إليه؛ تحقّق من مدخلات المستخدم ونظِّفها واستخدم استعلامات مُعاملة أو واجهات آمنة.",
    "medium": "راجِع مسار الشِّفرة المُشار إليه وعزِّز منطقه؛ وتحقّق من مدخلات المستخدم.",
    "low": "راجِع مسار الشِّفرة المُشار إليه وطبّق التعزيزات عند الإمكان.",
    "informational": "راجِع نمط الشِّفرة المُشار إليه؛ لا يلزم إجراء فوري.",
}
_REM_AR_FALLBACKS = {
    "nuclei": {
        "critical": "طبّق تصحيح المورّد أو الإصلاح المُشار إليه في قالب nuclei؛ وإن لم يتوفّر تصحيح فقيِّد الوصول الشبكي إلى نقطة النهاية المتأثّرة.",
        "high": "طبّق تصحيح المورّد أو الإصلاح المُشار إليه في قالب nuclei؛ وقيِّد الوصول الشبكي إلى نقطة النهاية المتأثّرة إن تعذّر التصحيح فورًا.",
        "medium": "طبّق تصحيح المورّد المُشار إليه في قالب nuclei عند الإمكان؛ وراجِع الإعداد المتأثّر وعزِّزه.",
        "low": "راجِع نتيجة nuclei وطبّق التعزيزات عند الإمكان؛ وراقِب صدور تصحيح من المورّد.",
        "informational": "راجِع المعلومات المكشوفة؛ وعزِّز الإعداد للحدّ من التعرّض.",
    },
    "semgrep": _REM_AR_CODE,
    "vulnhuntr": _REM_AR_CODE,
    "trivy": _REM_AR_PKG,
    "grype": _REM_AR_PKG,
    "syft": {
        "critical": "راجِع المكوّن المذكور؛ أزِل التبعيّات غير المستخدمة وأبقِ البقيّة مُصحَّحة.",
        "high": "راجِع المكوّن المذكور؛ أزِل التبعيّات غير المستخدمة وأبقِ البقيّة مُصحَّحة.",
        "medium": "راجِع المكوّن المذكور؛ ورقِّه إلى إصدار مُصحَّح عند توفّره.",
        "low": "راجِع المكوّن المذكور؛ وأبقِه مُصحَّحًا.",
        "informational": "راجِع المكوّن المذكور؛ لا يلزم إجراء فوري.",
    },
    "naabu": {
        "critical": "أغلِق المنافذ المفتوحة غير الضروريّة؛ وقيِّد الوصول إلى المنافذ اللازمة عبر جدار الحماية وأبقِ الخدمات مُصحَّحة.",
        "high": "أغلِق المنافذ المفتوحة غير الضروريّة؛ وقيِّد الوصول إلى المنافذ اللازمة عبر جدار الحماية وأبقِ الخدمات مُصحَّحة.",
        "medium": "أغلِق المنافذ المفتوحة غير الضروريّة؛ وقيِّد الوصول إلى المنافذ اللازمة عبر جدار الحماية.",
        "low": "راجِع المنافذ المفتوحة؛ وأغلِق ما ليس لازمًا منها.",
        "informational": "راجِع المنافذ المفتوحة؛ لا يلزم إجراء فوري.",
    },
    "portscan": {
        "critical": "أغلِق المنافذ المفتوحة غير الضروريّة؛ وقيِّد الوصول إلى المنافذ اللازمة عبر جدار الحماية وأبقِ الخدمات مُصحَّحة.",
        "high": "أغلِق المنافذ المفتوحة غير الضروريّة؛ وقيِّد الوصول إلى المنافذ اللازمة عبر جدار الحماية وأبقِ الخدمات مُصحَّحة.",
        "medium": "أغلِق المنافذ المفتوحة غير الضروريّة؛ وقيِّد الوصول إلى المنافذ اللازمة عبر جدار الحماية.",
        "low": "راجِع المنافذ المفتوحة؛ وأغلِق ما ليس لازمًا منها.",
        "informational": "راجِع المنافذ المفتوحة؛ لا يلزم إجراء فوري.",
    },
    "error-disclosure": {
        "critical": "عطِّل وضع التصحيح/التطوير على المضيفات المتاحة عبر الإنترنت وأعِد صفحات أخطاء عامّة؛ واحجب آثار التتبّع والشِّفرة ومسارات الملفات وترويسات الإصدار؛ وأزِل أو قيِّد بيئات الاختبار/التجهيز المكشوفة للعموم.",
        "high": "عطِّل وضع التصحيح/التطوير على المضيفات المتاحة عبر الإنترنت وأعِد صفحات أخطاء عامّة؛ واحجب آثار التتبّع والشِّفرة ومسارات الملفات وترويسات الإصدار؛ وأزِل أو قيِّد بيئات الاختبار/التجهيز المكشوفة للعموم.",
        "medium": "عطِّل وضع التصحيح/التطوير على المضيفات المتاحة عبر الإنترنت وأعِد صفحات أخطاء عامّة؛ واحجب آثار التتبّع والشِّفرة ومسارات الملفات وترويسات الإصدار؛ وأزِل أو قيِّد بيئات الاختبار/التجهيز المكشوفة للعموم.",
        "low": "أعِد صفحات أخطاء عامّة واحجب آثار التتبّع والشِّفرة وتفاصيل الإصدار؛ وراجِع سبب إتاحة صفحة التصحيح.",
        "informational": "راجِع مُخرَجات الخطأ واحجب أيّ آثار تتبّع أو مسارات أو تفاصيل إصدار.",
    },
    "origin-exposure": {
        "critical": "اضبط جدار حماية خادم الأصل ليقبل الاتصالات من نطاقات عناوين شبكة التوصيل (CDN) المنشورة فقط؛ وأزِل عناوين الأصل من سجلّات DNS/SPF/MX العامّة ومن النطاقات الفرعية غير الممرَّرة عبر CDN حتى لا يمكن تجاوز جدار حماية التطبيقات.",
        "high": "اضبط جدار حماية خادم الأصل ليقبل الاتصالات من نطاقات عناوين شبكة التوصيل (CDN) المنشورة فقط؛ وأزِل عناوين الأصل من سجلّات DNS/SPF/MX العامّة ومن النطاقات الفرعية غير الممرَّرة عبر CDN حتى لا يمكن تجاوز جدار حماية التطبيقات.",
        "medium": "اضبط جدار حماية خادم الأصل ليقبل الاتصالات من نطاقات عناوين شبكة التوصيل (CDN) المنشورة فقط؛ وأزِل عناوين الأصل من سجلّات DNS/SPF/MX العامّة ومن النطاقات الفرعية غير الممرَّرة عبر CDN حتى لا يمكن تجاوز جدار حماية التطبيقات.",
        "low": "قيِّد خادم الأصل على نطاقات عناوين CDN وتجنَّب نشر عناوين الأصل في DNS.",
        "informational": "تأكَّد من أنّ خادم الأصل لا يقبل إلا حركة مرور CDN؛ ونتائج المنافذ وTLS على المضيفات الممرَّرة تعكس حافة CDN لا خادم الأصل.",
    },
    "httpx": {
        "critical": "راجِع الخدمة المكشوفة؛ وعطِّل أو قيِّد الوصول إلى الخدمات غير الضروريّة وأبقِ البرمجيّات مُصحَّحة.",
        "high": "راجِع الخدمة المكشوفة؛ وعطِّل أو قيِّد الوصول إلى الخدمات غير الضروريّة وأبقِ البرمجيّات مُصحَّحة.",
        "medium": "راجِع الخدمة المكشوفة؛ وعزِّز إعدادها وأبقِ البرمجيّات مُصحَّحة.",
        "low": "راجِع الخدمة المكشوفة؛ وأبقِ البرمجيّات مُصحَّحة.",
        "informational": "راجِع معلومات الخدمة المكشوفة؛ لا يلزم إجراء فوري.",
    },
    "email-dns": {
        "critical": "أصلِح مصادقة بريد النطاق (SPF/DMARC) حتى تُرفَض الرسائل المزوَّرة التي تنتحل هذا النطاق.",
        "high": "شدِّد SPF إلى -all/~all مع إدراج المرسِلين الشرعيّين فقط، وطبِّق DMARC (p=quarantine أو p=reject) حتى تُرفَض الرسائل المزوَّرة.",
        "medium": "حدِّد آليّة all واضحة في SPF وطبِّق سياسة DMARC (p=quarantine أو p=reject) حتى تُرفَض الرسائل غير المُصادَق عليها.",
        "low": "ارفع سياسة DMARC من p=none إلى p=quarantine أو p=reject (بعد المراقبة) حتى يُتَّخَذ إجراء ضدّ الرسائل المزوَّرة لا مجرّد تسجيلها.",
        "informational": "تحقّق من وجود SPF وDMARC وتطبيقهما؛ فبدون سياسة DMARC مُطبَّقة يسهُل انتحال النطاق.",
    },
    "exposed-files": {
        "critical": "أزِل هذا الملفّ من جذر الويب (أو امنع الوصول إليه) فورًا، وبدِّل أيّ بيانات اعتماد كشفها — عُدَّها مُخترَقة.",
        "high": "أزِل هذا الملفّ من جذر الويب (أو امنع الوصول إليه)، وبدِّل أيّ بيانات اعتماد كشفها — عُدَّها مُخترَقة.",
        "medium": "أزِل هذا المسار من جذر الويب أو اقصُره على الشبكات الموثوقة؛ فلا ينبغي الوصول إليه دون مصادقة.",
        "low": "قيِّد هذا المسار أو أزِله؛ فلا ينبغي أن يصل إليه زائر مجهول.",
        "informational": "راجِع سبب تقديم هذا المسار وقيِّده إن لم يكن مُعدًّا للعموم.",
    },
    "targeted-validation": {
        "critical": "أُكِّد وجود هذه الثغرة على المضيف عبر قالبها الخاصّ — طبّق تصحيح المورّد فورًا وقيِّد الوصول حتى تصحيحه؛ والطلب/الاستجابة المحفوظان يعيدان إنتاجها.",
        "high": "أُكِّد وجود هذه الثغرة على المضيف عبر قالبها الخاصّ — طبّق تصحيح المورّد بأسرع وقت ممكن وقيِّد الوصول حتى تصحيحه؛ والطلب/الاستجابة المحفوظان يعيدان إنتاجها.",
        "medium": "أُكِّد وجود هذه الثغرة على المضيف عبر قالبها الخاصّ — طبّق تصحيح المورّد عند الإمكان وعزِّز الخدمة المتأثّرة.",
        "low": "راجِع النتيجة المؤكَّدة وطبّق تصحيح المورّد عند الإمكان.",
        "informational": "راجِع أيّ المرشّحات المبنيّة على الإصدار أكّدها التحقّق المُوجَّه، وأيّها بقي مرشّحًا، وأيّها تعذّر اختباره؛ والمرشّح غير المؤكَّد لا يُعَدّ مستبعَدًا.",
    },
    "drag0n.operator": {
        "critical": "راجِع الإجراء المُستغَلّ؛ وطبّق تصحيحات المورّد وقيِّد الوصول الشبكي إلى النظام المتأثّر حتى تصحيحه.",
        "high": "راجِع الإجراء المُستغَلّ؛ وطبّق تصحيحات المورّد وقيِّد الوصول الشبكي إلى النظام المتأثّر.",
        "medium": "راجِع الإجراء المُستغَلّ؛ وطبّق تصحيحات المورّد وعزِّز النظام المتأثّر.",
        "low": "راجِع الإجراء المُستغَلّ وعزِّز النظام المتأثّر.",
        "informational": "راجِع الإجراء المُستغَلّ؛ لا يلزم إجراء فوري.",
    },
}
_REM_AR_DEFAULT = {
    "critical": "طبّق تصحيح المورّد فورًا؛ واعزِل النظام المتأثّر أو قيِّد الوصول إليه حتى تصحيحه.",
    "high": "طبّق تصحيح المورّد بأسرع وقت ممكن؛ وقيِّد الوصول إلى النظام المتأثّر.",
    "medium": "طبّق تصحيح المورّد عند الإمكان؛ وراجِع الإعداد المتأثّر وعزِّزه.",
    "low": "راجِع النتيجة وطبّق التعزيزات عند الإمكان؛ وراقِب التصحيحات.",
    "informational": "راجِع المعلومات المكشوفة؛ وعزِّز الإعداد للحدّ من التعرّض.",
}

REMEDIATION = {
    "en": {"fallbacks": _REM_EN_FALLBACKS, "default": _REM_EN_DEFAULT},
    "ar": {"fallbacks": _REM_AR_FALLBACKS, "default": _REM_AR_DEFAULT},
}


def sev(key: str, lang: str) -> str:
    """Severity display word. EN returns the raw key (byte-identity)."""
    return key if lang == "en" else SEVERITY_AR.get(key, key)


def enum(value: str, lang: str, table: dict) -> str:
    """Localize a closed-enum value; EN (and any unmapped value) returns it raw."""
    return value if lang == "en" else table.get(value, value)


def impact(kind: str, severity: str, lang: str) -> str:
    """Impact text, chosen by finding kind then severity. kind='hardening'
    (trivy misconfig/IaC) uses honest posture language; anything else uses the
    exploitable-vulnerability wording. EN 'vuln' text is byte-identical to the
    pre-B2 IMPACT so non-config findings never shift."""
    table = IMPACT_HARDENING if kind == "hardening" else IMPACT
    lang_key = lang if lang in table else "en"   # key off the selected table
    return table[lang_key].get(severity, "")


def remediation(lang: str, tool: str, severity: str) -> str:
    """Localized fallback remediation (used only when a finding has none of its
    own). Mirrors the EN priority: tool+severity, then severity default."""
    cat = REMEDIATION.get(lang, REMEDIATION["en"])
    tool_fb = cat["fallbacks"].get(tool, {})
    if severity in tool_fb:
        return tool_fb[severity]
    return cat["default"].get(severity, cat["default"]["informational"])
