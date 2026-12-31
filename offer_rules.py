"""Internship / scholarship / job offers. Flags a COMBINATION of signals, never one alone."""
import re

from Risk.scoring import Finding, make_finding

_REWARD = r"\b(stipend|scholarships?|salary|earn|income)\b[^\n]{0,50}?(₹|\brs\.?|\binr\b|\$)\s?\d[\d,]*"
_FORM = r"https?://(forms\.gle/|docs\.google\.com/forms/)\S+"
_EXTRAS = [
    r"\b(government|govt\.?)\b[^\n]{0,20}\bcertifi",
    r"\b(no\s+(prior\s+)?experience|open\s+to\s+all)\b",
    r"\b(remote|work\s+from\s+home)\b",
]
_FEE = (r"\b(pay|submit|deposit)\b[^.\n]{0,40}\b(registration|application|enrol?ment|training|security)\s+(fee|deposit|amount)\b"
        r"|\b(registration|application|enrol?ment)\s+fee\s*(of|:)?\s*(₹|rs\.?|inr|\$)\s?\d")


_BIG_PAY = 25000  # rupees per period; below this an amount alone is not treated as unusual
_SIGNALS = [
    ("Sign-up through a public form", _FORM, "Anyone can create a public form, so it does not show who is collecting your details."),
    ("Unusually large payment promised", r"\b(?:stipend|salary|earn|income|scholarships?)\b[^\n]{0,50}?(?:₹|\brs\.?|\binr\b)\s?(\d[\d,]*)", "Check that the organiser really pays this much for this kind of role."),
    ("No experience needed", r"\bno\s+(?:prior\s+)?experience(?:\s+(?:is\s+)?(?:required|needed))?\b|\bopen\s+to\s+all(?:\s+years)?\b", "Easy entry together with high rewards deserves a closer look."),
    ("Government certificate with no named body", r"\b(?:government|govt\.?)\b[^\n]{0,20}?\bcertifi\w*", "No issuing department is named, so the claim cannot be checked from this text."),
    ("Institute referral code or link claimed", r"\bIIT\b[^.\n]{0,30}?\b(?:referral|code)\b(?:\s+\w*\d\w*)?|\b(?:referral|code)\b[^.\n]{0,30}?\bIIT\w*", "Using an institute's name does not show that it is involved. Confirm on its official website."),
    ("Pressure to apply quickly", r"\b(?:limited\s+(?:seats|slots|time)|apply\s+(?:immediately|today)|last\s+chance|hurry)\b", "Time pressure leaves less room to check the offer."),
]


def _combined_signals(text: str, source: str) -> list[Finding]:
    """One finding per matched signal, only when three or more appear,
    including unusually high pay or an institute claim, in an internship or job style offer."""
    if not re.search(r"\b(intern(ship)?|stipend|scholarship|job|hiring|placement|vacancy)\b", text, re.IGNORECASE):
        return []
    hits = []
    for name, pattern, why in _SIGNALS:
        match = re.search(pattern, text, re.IGNORECASE)
        if not match:
            continue
        if name.startswith("Unusually") and int(match.group(1).replace(",", "") or 0) < _BIG_PAY:
            continue
        hits.append((name, match.group(0), why))
    strong = any(name.startswith(("Unusually", "Institute")) for name, _, _ in hits)
    if len(hits) < 3 or not strong:
        return []
    return [make_finding(
        name, f"{why} One of {len(hits)} warning signs found together; none of them alone proves fraud.",
        dimension="trustworthiness", severity="Low", category="language",
        evidence=evidence, source=source, confidence="low") for name, evidence, why in hits]


def offer_findings(text: str, source: str) -> list[Finding]:
    found = []
    reward = re.search(_REWARD, text, re.IGNORECASE)
    form = re.search(_FORM, text, re.IGNORECASE)
    extras = sum(bool(re.search(p, text, re.IGNORECASE)) for p in _EXTRAS)
    if reward and form and extras:
        found.append(make_finding(
            "Offer that needs checking",
            "This promises money or benefits and collects sign-ups through a public form. Real programmes can do "
            "this too, so it is not proof of fraud. Find the organiser and confirm the offer on their official website.",
            dimension="trustworthiness", severity="Moderate", weight=1.5, category="language",
            evidence=f"{reward.group(0)} | {form.group(0)}", source=source, confidence="low"))
    fee = re.search(_FEE, text, re.IGNORECASE)
    if fee:
        found.append(make_finding(
            "Fee requested to apply or join",
            "You are asked to pay to apply or join. Confirm with the organisation through its official website first.",
            dimension="security", severity="High", category="payment",
            evidence=fee.group(0), source=source, confidence="medium"))
    found.extend(_combined_signals(text, source))
    return found
