"""PhishLens core: explainable risk scoring for suspicious links and messages.

Every check returns a (points, reason) pair so the user can see exactly why
something was flagged. No external API calls, so it works offline and fast.
"""
import ipaddress
import re
from urllib.parse import urlparse

# Brands that scam messages in India most often impersonate.
BRANDS = [
    "sbi", "onlinesbi", "hdfc", "hdfcbank", "icici", "icicibank", "axisbank",
    "kotak", "paytm", "phonepe", "gpay", "googlepay", "amazon", "flipkart",
    "irctc", "incometax", "uidai", "aadhaar", "npci", "epfo", "indiapost",
    "bescom", "airtel", "jio", "netflix", "whatsapp", "instagram", "facebook",
]
OFFICIAL_DOMAINS = {
    "onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com",
    "kotak.com", "paytm.com", "phonepe.com", "amazon.in", "amazon.com",
    "flipkart.com", "irctc.co.in", "incometax.gov.in", "uidai.gov.in",
    "npci.org.in", "epfindia.gov.in", "indiapost.gov.in", "bescom.co.in",
    "airtel.in", "jio.com", "netflix.com", "whatsapp.com", "instagram.com",
    "facebook.com", "google.com",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly",
              "rb.gy", "shorturl.at", "tiny.cc", "ow.ly"}
RISKY_TLDS = {"xyz", "top", "club", "online", "site", "icu", "buzz", "live",
              "click", "link", "work", "rest", "tk", "ml", "ga", "cf", "gq", "shop"}
PATH_WORDS = ["login", "verify", "kyc", "update", "secure", "account", "bank",
              "refund", "reward", "unlock", "otp", "pan", "aadhaar", "wallet"]

MSG_PATTERNS = [
    (25, r"\b(kyc|pan|aadhaar)\b.{0,40}\b(update|expire|expired|block|suspend)", "Asks you to update KYC/PAN/Aadhaar under threat of blocking"),
    (25, r"\b(share|send|tell|enter)\b.{0,25}\b(otp|pin|cvv|password)\b", "Asks for an OTP, PIN, CVV or password (no real bank does this)"),
    (20, r"\b(account|card|sim|number)\b.{0,30}\b(block|blocked|suspend|deactivat)", "Threatens to block your account, card or SIM"),
    (20, r"\b(lottery|won|winner|prize|cashback|reward|gift)\b", "Promises a prize, reward or cashback"),
    (15, r"\b(urgent|immediately|within 24 ?hours|today only|last chance|act now)\b", "Creates false urgency"),
    (20, r"\b(electricity|power)\b.{0,40}\b(disconnect|cut)", "Electricity disconnection threat (a common bill scam)"),
    (20, r"\b(enter|use)\b.{0,20}\bupi pin\b.{0,30}\b(receive|get|credit)", "Says you must enter a UPI PIN to receive money (PIN is only for paying)"),
    (20, r"\.apk\b|install (this|the) app|anydesk|teamviewer|quicksupport", "Asks you to install an APK or remote-access app"),
    (15, r"\b(work from home|part[- ]time job|earn rs\.?|earn ₹|daily income|like videos)\b", "Too-good-to-be-true job or task offer"),
    (10, r"\b(dear customer|dear user|valued customer)\b", "Generic greeting instead of your name"),
    (15, r"\b(customs|parcel|courier|fedex)\b.{0,40}\b(seized|held|drugs|pay)", "Parcel/customs scare (a common 'digital arrest' opener)"),
]
URL_RE = re.compile(r"(https?://[^\s<>\"']+|www\.[^\s<>\"']+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?:/[^\s]*)?)", re.I)


def _levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _registered_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "gov", "org", "net", "ac", "edu"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def analyze_url(raw: str) -> dict:
    url = raw.strip()
    if not re.match(r"^[a-z]+://", url, re.I):
        url = "http://" + url
    p = urlparse(url)
    host = (p.hostname or "").lower()
    findings = []

    def add(points, reason):
        findings.append({"points": points, "reason": reason})

    if not host:
        return {"input": raw, "score": 0, "verdict": "Unknown", "findings": [
            {"points": 0, "reason": "Could not read a domain from this link"}]}

    reg = _registered_domain(host)
    is_official = host in OFFICIAL_DOMAINS or reg in OFFICIAL_DOMAINS

    try:
        ipaddress.ip_address(host)
        add(30, "Uses a raw IP address instead of a domain name")
    except ValueError:
        pass
    if p.scheme == "http":
        add(10, "Not encrypted (http, not https)")
    if "@" in p.netloc:
        add(25, "Has an '@' in the address, which hides the real destination")
    if host.startswith("xn--") or ".xn--" in host:
        add(25, "Punycode domain, often used for look-alike letters")
    if reg in SHORTENERS:
        add(15, "Shortened link hides where it really goes")
    tld = host.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        add(15, f"Cheap top-level domain '.{tld}' that scammers use a lot")
    if host.count(".") >= 4:
        add(10, "Unusually many subdomains")
    if reg.count("-") >= 2:
        add(10, "Many hyphens in the domain name")
    if len(url) > 100:
        add(5, "Very long link")

    if not is_official:
        labels = re.split(r"[.-]", host)
        hit = None
        for brand in BRANDS:
            for label in labels:
                if label == brand or (len(brand) >= 4 and brand in label):
                    hit = (brand, "contains")
                    break
                if len(brand) >= 5 and 0 < _levenshtein(label, brand) <= 2:
                    hit = (brand, "looks like")
                    break
            if hit:
                break
        if hit:
            brand, kind = hit
            msg = (f"Domain {kind} the brand '{brand}' but is not its official site"
                   if kind == "contains" else
                   f"Domain is a misspelling of '{brand}' (look-alike)")
            add(35, msg)

    path = (p.path + "?" + p.query).lower()
    words = [w for w in PATH_WORDS if w in path]
    if words:
        add(min(20, 7 * len(words)), "Link path uses bait words: " + ", ".join(words[:4]))

    score = min(100, sum(f["points"] for f in findings))
    if is_official and score < 40:
        findings.append({"points": 0, "reason": f"{reg} is a known official domain"})
        score = min(score, 10)
    return {"input": raw, "domain": host, "score": score,
            "verdict": verdict(score), "findings": findings}


def analyze_message(text: str) -> dict:
    lower = text.lower()
    findings = []
    for points, pattern, reason in MSG_PATTERNS:
        if re.search(pattern, lower):
            findings.append({"points": points, "reason": reason})
    links = [m.group(0).rstrip(".,)") for m in URL_RE.finditer(text)]
    link_results = [analyze_url(u) for u in links[:5]]
    if link_results:
        worst = max(r["score"] for r in link_results)
        if worst >= 40:
            findings.append({"points": 25, "reason": "Contains a risky link (see link analysis)"})
        else:
            findings.append({"points": 5, "reason": "Contains a link; open only if you expected it"})
    if re.search(r"\b(call|whatsapp|contact)\b.{0,20}\b[6-9]\d{9}\b", lower):
        findings.append({"points": 10, "reason": "Asks you to call or message a personal mobile number"})
    score = min(100, sum(f["points"] for f in findings))
    return {"input": text, "score": score, "verdict": verdict(score),
            "findings": findings, "links": link_results}


def verdict(score: int) -> str:
    if score >= 60:
        return "Dangerous"
    if score >= 30:
        return "Suspicious"
    return "Looks safe"


def analyze(text: str) -> dict:
    """Pick link or message mode automatically."""
    t = text.strip()
    if " " not in t and URL_RE.fullmatch(t):
        return {"mode": "link", **analyze_url(t)}
    return {"mode": "message", **analyze_message(t)}
