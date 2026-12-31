"""Shared risk-level rules for the Content Analysis Engine (Part 1).

This module holds the definitions both developers must agree on:
risk levels, score cut-offs, scoring points per severity and the
dimension names. It also holds simple URL structure checks that are
shared by the document and email modules. Deeper URL and domain
intelligence belongs to Part 2 (intelligence_engine/urls).
"""
from __future__ import annotations

import re
from enum import Enum
from urllib.parse import unquote, urlparse

# --------------------------------------------------------------------------
# Risk levels
# --------------------------------------------------------------------------

class RiskLevel(str, Enum):
    LOW = "Low"
    MODERATE = "Moderate"
    HIGH = "High"
    CRITICAL = "Critical"


SEVERITY_ORDER = {"Low": 0, "Moderate": 1, "High": 2, "Critical": 3}

# Points a single finding adds to its dimension score (capped at 100).
SEVERITY_POINTS = {"Low": 8, "Moderate": 18, "High": 30, "Critical": 45}

# Lower cut-off for each level. Anything below 25 is Low.
_LEVEL_CUTOFFS = (
    (75, RiskLevel.CRITICAL),
    (50, RiskLevel.HIGH),
    (25, RiskLevel.MODERATE),
)

DIMENSIONS = ("authenticity", "security", "trustworthiness")

# How much each dimension counts towards the overall score, per content type.
# Dimensions with no findings are left out of the weighted average.
DIMENSION_WEIGHTS = {
    "document": {"authenticity": 0.25, "security": 0.50, "trustworthiness": 0.25},
    "email": {"authenticity": 0.20, "security": 0.50, "trustworthiness": 0.30},
    "text": {"authenticity": 0.20, "security": 0.50, "trustworthiness": 0.30},
    "image": {"authenticity": 0.70, "security": 0.15, "trustworthiness": 0.15},
}

# Bump applied when findings appear in two or more dimensions.
CROSS_DIMENSION_FACTOR = 1.10


def level_for_score(score: float) -> RiskLevel:
    """Map a 0-100 score to a risk level."""
    value = max(0.0, min(100.0, float(score)))
    for cutoff, level in _LEVEL_CUTOFFS:
        if value >= cutoff:
            return level
    return RiskLevel.LOW


def max_severity(severities) -> str:
    """Return the highest severity in an iterable, or 'Low' if empty."""
    best = "Low"
    for sev in severities:
        if SEVERITY_ORDER.get(sev, -1) > SEVERITY_ORDER[best]:
            best = sev
    return best


# --------------------------------------------------------------------------
# URL structural heuristics (shared by documents and emails)
# --------------------------------------------------------------------------

OFFICIAL_DOMAINS = {
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "office365.com", "outlook.com", "microsoftonline.com"},
    "google": {"google.com", "gmail.com", "google.co.in", "youtube.com", "drive.google.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazonses.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "hdfc": {"hdfcbank.com", "hdfc.com"},
    "icici": {"icicibank.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.com"},
    "axisbank": {"axisbank.com"},
    "kotak": {"kotak.com"},
    "irs": {"irs.gov"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "adobe": {"adobe.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "zoom": {"zoom.us", "zoom.com"},
}

# Tokens too short or too generic to search for in a URL.
_BRAND_MIN_LEN = 4

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "link", "work", "gq", "tk", "ml",
    "cf", "buzz", "cam", "rest", "icu", "shop", "live", "monster", "sbs",
    "cfd", "country", "stream", "download", "racing", "loan",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "v.gd",
}

DANGEROUS_URL_EXTENSIONS = {
    "exe", "scr", "js", "jse", "vbs", "bat", "cmd", "ps1", "jar", "msi",
    "lnk", "iso", "img", "apk", "hta", "wsf", "com", "pif", "zip", "rar",
}

_TWO_PART_TLDS = {
    "co.in", "co.uk", "org.in", "net.in", "ac.in", "gov.in", "com.au",
    "net.au", "co.za", "com.br", "co.jp", "com.sg", "com.pk",
}

_URL_RE = re.compile(r"(?i)\b(?:https?://|hxxps?://|www\.)[^\s<>\"'\)\]]+")
_URL_TRAILING = ".,;:!?)]}'\""


def extract_urls(text: str, defang: bool = True) -> list[str]:
    """Find URLs in free text. Handles common defanged forms (hxxp://)."""
    found: list[str] = []
    for match in _URL_RE.finditer(text or ""):
        url = match.group(0).rstrip(_URL_TRAILING)
        if defang:
            url = (
                url.replace("hxxps://", "https://")
                .replace("hxxp://", "http://")
                .replace("[.]", ".")
                .replace("(.)", ".")
            )
        if url.lower().startswith("www."):
            url = "http://" + url
        if url not in found:
            found.append(url)
    return found


def domain_of(url_or_host: str) -> str:
    """Return the lower-case host for a URL, or the cleaned input if it is a host."""
    raw = (url_or_host or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    try:
        host = urlparse(raw).hostname or ""
    except ValueError:
        return ""
    return host.lower().strip(".")


def registrable_domain(host: str) -> str:
    """Approximate the registrable domain (e.g. mail.example.co.uk -> example.co.uk)."""
    host = (host or "").lower().strip(".")
    if not host or _is_ip(host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in _TWO_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _is_ip(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host or ""))


def levenshtein(a: str, b: str) -> int:
    """Small edit-distance helper for lookalike-domain checks."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _host_variants(host: str) -> set[str]:
    """Skeleton forms used to spot character substitution (paypa1 -> paypal)."""
    text = host.lower()
    text = unquote(text)
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})
    forms = {text, text.translate(table)}
    forms |= {f.replace("rn", "m").replace("vv", "w") for f in list(forms)}
    return forms


def _signal(code, kind, severity, explanation, url):
    return {
        "code": code,
        "type": kind,
        "severity": severity,
        "explanation": explanation,
        "evidence": url[:300],
    }


def url_signals(url: str) -> list[dict]:
    """Return structural warning signals for one URL.

    These are deterministic checks on the URL text only. They do not use
    any reputation service or network lookup.
    """
    signals: list[dict] = []
    if not url:
        return signals
    try:
        parsed = urlparse(url)
    except ValueError:
        return signals
    if parsed.scheme.lower() not in ("http", "https"):
        return signals

    host = (parsed.hostname or "").lower()
    if not host:
        return signals
    reg = registrable_domain(host)
    tld = reg.rsplit(".", 1)[-1] if "." in reg else ""
    path = unquote(parsed.path or "").lower()
    full_lower = url.lower()

    if parsed.scheme.lower() == "http":
        signals.append(_signal("url_http", "Unencrypted link", "Low",
                               "The link uses plain HTTP. Data sent over it is not encrypted.", url))

    if _is_ip(host):
        signals.append(_signal("url_ip_literal", "Raw IP address link", "High",
                               "The link points to a numeric IP address instead of a named website. "
                               "Legitimate organisations rarely share links this way.", url))

    if host.startswith("xn--") or ".xn--" in host:
        signals.append(_signal("url_punycode", "Punycode domain", "High",
                               "The domain uses Punycode characters that can imitate a familiar name. "
                               "The visible name may not be the real one.", url))

    if reg in SHORTENERS:
        signals.append(_signal("url_shortener", "Shortened link", "Moderate",
                               "The link is shortened, so the final destination is hidden.", url))

    if tld in SUSPICIOUS_TLDS:
        signals.append(_signal("url_suspicious_tld", "Uncommon domain ending", "Moderate",
                               f"The domain ends in '.{tld}'. This ending is often used for short-lived "
                               "or low-cost sites, so check the sender before you open it.", url))

    if parsed.username or "@" in (parsed.netloc or ""):
        signals.append(_signal("url_userinfo", "Misleading link with '@'", "High",
                               "The part before '@' is ignored by the browser. It can be used to make a "
                               "different site look like a trusted one.", url))

    labels = host.split(".")
    if len(labels) >= 5:
        signals.append(_signal("url_many_subdomains", "Many subdomains", "Moderate",
                               "The address has an unusually deep chain of subdomains. This can make a "
                               "foreign site look like part of a trusted one.", url))

    try:
        port = parsed.port
    except ValueError:  # a port such as 99999 must not crash the analysis
        port = None
        signals.append(_signal("url_bad_port", "Invalid network port", "Moderate",
                               "The link contains a port number that cannot exist.", url))
    if port and port not in (80, 443):
        signals.append(_signal("url_odd_port", "Unusual network port", "Low",
                               f"The link uses port {port} instead of the standard web ports.", url))

    ext_match = re.search(r"\.([a-z0-9]{2,5})$", path)
    if ext_match and ext_match.group(1) in DANGEROUS_URL_EXTENSIONS - {"zip", "rar"}:
        signals.append(_signal("url_dangerous_file", "Direct download of a risky file type", "High",
                               f"The link asks for a '.{ext_match.group(1)}' file to be downloaded. "
                               "Files of this type can run code on your device.", url))

    if len(url) > 120:
        signals.append(_signal("url_long", "Very long link", "Low",
                               "The link is unusually long. Hidden tracking or bait text is common in long links.", url))

    matched_brand = False
    for brand, official in OFFICIAL_DOMAINS.items():
        if len(brand) < _BRAND_MIN_LEN:
            continue
        if reg in official or any(reg.endswith("." + d) for d in official):
            matched_brand = True
            break
        official_tokens = {d.split(".")[0] for d in official}
        official_tokens.add(brand)
        sub_labels = labels[:-2] if len(labels) > 2 else []
        brand_in_sub = any(lbl in official_tokens for lbl in sub_labels) and not any(
            host.endswith("." + d) or host == d for d in official)
        brand_in_reg = brand in reg and reg not in official
        if brand_in_sub:
            signals.append(_signal("url_brand_subdomain", "Trusted name inside a foreign domain", "High",
                                   f"The link contains the name '{brand}', but the real site is '{reg}', "
                                   "which is not owned by that organisation.", url))
            matched_brand = True
            break
        if brand_in_reg:
            # Only flag when the brand is not the whole first label (e.g. paypal-secure.com).
            first = reg.split(".")[0]
            if first != brand:
                signals.append(_signal("url_brand_lookalike", "Lookalike domain using a trusted name", "High",
                                       f"The domain '{reg}' contains the trusted name '{brand}' with extra text. "
                                       "This is a common way to make a fake site look real.", url))
                matched_brand = True
                break

    if not matched_brand:
        first_label = reg.split(".")[0] if reg else ""
        for brand, official in OFFICIAL_DOMAINS.items():
            if len(brand) < _BRAND_MIN_LEN:
                continue
            for form in _host_variants(first_label):
                for real in {brand} | {d.split(".")[0] for d in official}:
                    if len(real) < _BRAND_MIN_LEN or form == real:
                        continue
                    if levenshtein(form, real) <= 1 and abs(len(form) - len(real)) <= 1:
                        signals.append(_signal("url_brand_typo", "Misspelled trusted domain", "High",
                                               f"The domain '{reg}' is one character away from a trusted "
                                               "organisation domain. It may be a lookalike site.", url))
                        matched_brand = True
                        break
                if matched_brand:
                    break
            if matched_brand:
                break

    # Remove duplicates by code, keep first.
    seen: set[str] = set()
    unique: list[dict] = []
    for sig in signals:
        if sig["code"] not in seen:
            seen.add(sig["code"])
            unique.append(sig)
    return unique
