"""مولّد تلقائياً — مكتبة veribits لـ APL.

مكتبة veribits للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية veribits، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

VERIBITS_FUNCS = {
    "فيريبيتس_ثريت_ينتيل_ثريت_ينتيل_API": "veribits.threat_intel.ThreatIntelAPI",
    "فيريبيتس_ثريت_ينتيل_ثريت_ينتيل_API_فينجيربرينت": "veribits.threat_intel.ThreatIntelAPI.fingerprint",
    "فيريبيتس_ثريت_ينتيل_ثريت_ينتيل_API_لوكوب": "veribits.threat_intel.ThreatIntelAPI.lookup",
    "فيريبيتس_ثريت_ينتيل_ثريت_ينتيل_API_يارا_سكان": "veribits.threat_intel.ThreatIntelAPI.yara_scan",
    "فيريبيتس_ساندبوكس_ساندبوكس_API": "veribits.sandbox.SandboxAPI",
    "فيريبيتس_ساندبوكس_ساندبوكس_API_ستاتوس": "veribits.sandbox.SandboxAPI.status",
    "فيريبيتس_ساندبوكس_ساندبوكس_API_سوبميت": "veribits.sandbox.SandboxAPI.submit",
    "فيريبيتس_ساندبوكس_ساندبوكس_API_قائمة_سوبميسيونس": "veribits.sandbox.SandboxAPI.list_submissions",
    "فيريبيتس_ساندبوكس_ساندبوكس_API_نتيجة": "veribits.sandbox.SandboxAPI.result",
    "فيريبيتس_سيكد_سيكدابي": "veribits.cicd.CICDAPI",
    "فيريبيتس_سيكد_سيكدابي_جلب_بوليسي": "veribits.cicd.CICDAPI.get_policy",
    "فيريبيتس_سيكد_سيكدابي_جينيرات_سبوم": "veribits.cicd.CICDAPI.generate_sbom",
    "فيريبيتس_سيكد_سيكدابي_سكان_ديبيندينسيس": "veribits.cicd.CICDAPI.scan_dependencies",
    "فيريبيتس_سيكد_سيكدابي_سكان_سيكريتس": "veribits.cicd.CICDAPI.scan_secrets",
    "فيريبيتس_سيكد_سيكدابي_يفالوات_بوليسي": "veribits.cicd.CICDAPI.evaluate_policy",
    "فيريبيتس_كريبتو_كريبتو_API": "veribits.crypto.CryptoAPI",
    "فيريبيتس_كريبتو_كريبتو_API_بوبليش_مفتاح": "veribits.crypto.CryptoAPI.publish_key",
    "فيريبيتس_كريبتو_كريبتو_API_فاليدات_سيرتيفيكات": "veribits.crypto.CryptoAPI.validate_certificate",
    "فيريبيتس_كريبتو_كريبتو_API_فيريفي_سيجناتور": "veribits.crypto.CryptoAPI.verify_signature",
    "فيريبيتس_كريبتو_كريبتو_API_لوكوب_مفتاح": "veribits.crypto.CryptoAPI.lookup_key",
    "فيريبيتس_كلينت_فيري_بيتس": "veribits.client.VeriBits",
    "فيريبيتس_كلينت_فيري_بيتس_بوست": "veribits.client.VeriBits.post",
    "فيريبيتس_كلينت_فيري_بيتس_جلب": "veribits.client.VeriBits.get",
    "فيريبيتس_كلينت_فيري_بيتس_ريكويست": "veribits.client.VeriBits.request",
    "فيريبيتس_يكسيبتيونس_API_خطأ": "veribits.exceptions.APIError",
    "فيريبيتس_يكسيبتيونس_اوثينتيكاتيون_خطأ": "veribits.exceptions.AuthenticationError",
    "فيريبيتس_يكسيبتيونس_فاليداتيون_خطأ": "veribits.exceptions.ValidationError",
    "فيريبيتس_يكسيبتيونس_فيري_بيتس_خطأ": "veribits.exceptions.VeriBitsError",
    "فيريبيتس_يكسيبتيونس_معدل_حد_خطأ": "veribits.exceptions.RateLimitError",
}

VERIBITS_CONSTS = {
}

IMPORT_MODULES = ['veribits', 'veribits.cicd', 'veribits.client', 'veribits.crypto', 'veribits.exceptions', 'veribits.sandbox', 'veribits.threat_intel']
IMPORT_CHECK = r"(?<![\w.])(?:veribits)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

VERIBITS_HELP = [
    "# veribits - مكتبة veribits للغة APL",
]

_VERIBITS_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _veribits_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in VERIBITS_CONSTS:
        return VERIBITS_CONSTS[word]
    if word in VERIBITS_FUNCS:
        return VERIBITS_FUNCS[word] + (open_paren or "")
    return match.group(0)


def VERIBITS_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _VERIBITS_TOKEN.sub(_veribits_replace, text)
