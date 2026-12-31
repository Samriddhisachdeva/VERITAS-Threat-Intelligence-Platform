"""Cross-document and cross-modal contradiction detection.

Compares organisations, sender identities, dates, contacts, amounts, domains,
instructions and claimed affiliations across related items. Uses
normalisation, fuzzy matching and token similarity.

Ordinary differences (for example two invoices with different totals) are
reported as potential conflicts with a low severity and a clear note. A
conflict is raised to a suspicious level only when there is supporting
evidence, such as a lookalike domain, changed payment target, or the same
sender name with a different address.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Optional

from Risk.severity import OFFICIAL_DOMAINS, domain_of, extract_urls, levenshtein, registrable_domain

# --------------------------------------------------------------------------
# Extraction
# --------------------------------------------------------------------------

DATE_PATTERNS = [
    (re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b"), lambda m: f"{m.group(1)}-{m.group(2)}-{m.group(3)}"),
    (re.compile(r"\b(\d{1,2})[/-](\d{1,2})[/-](\d{2,4})\b"),
     lambda m: f"{m.group(3) if len(m.group(3)) == 4 else '20' + m.group(3)}-{int(m.group(2)):02d}-{int(m.group(1)):02d}"),
    (re.compile(r"\b(\d{1,2})\s+(January|February|March|April|May|June|July|August|September|October|November|December)\s+(\d{4})\b", re.I),
     lambda m: _month_date(m.group(3), m.group(2), m.group(1))),
    (re.compile(r"\b(January|February|March|April|May|June|July|August|September|October|November|December)\s+(\d{1,2}),?\s+(\d{4})\b", re.I),
     lambda m: _month_date(m.group(3), m.group(1), m.group(2))),
]

_MONTHS = {m: i for i, m in enumerate(
    ["january", "february", "march", "april", "may", "june", "july", "august",
     "september", "october", "november", "december"], 1)}


def _month_date(year, month, day):
    return f"{int(year):04d}-{_MONTHS.get(str(month).lower(), 1):02d}-{int(day):02d}"


AMOUNT_RE = re.compile(
    r"(?i)(?:(?P<cur1>₹|rs\.?|inr|usd|\$|€|£)\s?(?P<num1>\d[\d,]*(?:\.\d{1,2})?)|"
    r"(?P<num2>\d[\d,]*(?:\.\d{1,2})?)\s?(?P<cur2>rupees|dollars|usd|inr|eur|euros?))")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?<![\w-])(?:\+?\d{1,3}[\s-]?)?(\d{10})(?![\w-])")
FROM_RE = re.compile(r"(?im)^\s*From:\s*(.+)$")
ORG_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9&.'-]*(?:\s+[A-Z][A-Za-z0-9&.'-]*){0,4}\s+"
    r"(?:Pvt\.?\s*Ltd\.?|Private\s+Limited|Limited|Ltd\.?|LLP|Inc\.?|Corp\.?|Corporation|"
    r"Bank|University|Institute|Trust|Foundation|Company))\b")
AFFILIATION_RE = re.compile(
    r"\b(?:affiliated\s+with|authori[sz]ed\s+by|certified\s+by|approved\s+by|in\s+partnership\s+with|"
    r"on\s+behalf\s+of|recogni[sz]ed\s+by|registered\s+with)\s+([A-Z][A-Za-z0-9&.' -]{2,60})",
    re.I)
ACCOUNT_RE = re.compile(r"(?i)\b(?:account\s*(?:number|no\.?|#)?|a/c|upi\s*(?:id)?)\s*[:\-]?\s*([A-Za-z0-9@._-]{6,})")
FEE_NONE_RE = re.compile(r"\b(no\s+(?:registration|application|processing)?\s*fee|free\s+of\s+cost|no\s+charge)\b", re.I)
FEE_RE = re.compile(r"\b(registration|application|processing|training)\s+fee\b", re.I)

_ACTION_PATTERNS = {
    "pay": re.compile(r"\b(pay|transfer|remit|send\s+money|deposit)\b", re.I),
    "register": re.compile(r"\b(register|apply|sign\s*up|enrol+|submit\s+(?:the\s+)?form)\b", re.I),
    "verify": re.compile(r"\b(verify|confirm|validate|re-?activate)\b", re.I),
    "call": re.compile(r"\b(call|contact|phone|whatsapp)\b", re.I),
}


def _norm(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def _org_core(value: str) -> str:
    text = re.sub(r"(?i)\b(pvt\.?|private|ltd\.?|limited|llp|inc\.?|corp\.?|corporation|co\.?|company)\b", "", value or "")
    return re.sub(r"[^a-z0-9]", "", text.lower())


@dataclass
class Claim:
    value: str
    normalized: str
    location: str = ""


@dataclass
class ExtractedClaims:
    item_id: str
    content_type: str = "text"
    organizations: list[Claim] = field(default_factory=list)
    senders: list[Claim] = field(default_factory=list)
    dates: list[Claim] = field(default_factory=list)
    contacts: list[Claim] = field(default_factory=list)
    amounts: list[Claim] = field(default_factory=list)
    domains: list[Claim] = field(default_factory=list)
    instructions: list[Claim] = field(default_factory=list)
    affiliations: list[Claim] = field(default_factory=list)

    def all_claims(self) -> dict[str, list[Claim]]:
        return {
            "organizations": self.organizations, "senders": self.senders, "dates": self.dates,
            "contacts": self.contacts, "amounts": self.amounts, "domains": self.domains,
            "instructions": self.instructions, "affiliations": self.affiliations,
        }


def _loc(text: str, index: int) -> str:
    line = text.count("\n", 0, index) + 1
    sentence = len(re.split(r"[.!?]\s+", text[:index]))
    return f"line {line}, sentence {sentence}"


def extract_claims(item_id: str, text: str, content_type: str = "text") -> ExtractedClaims:
    text = text or ""
    out = ExtractedClaims(item_id=item_id, content_type=content_type)
    seen: dict[str, set[str]] = {}

    def add(field_name: str, value: str, normalized: str, location: str):
        values = seen.setdefault(field_name, set())
        key = normalized.lower()
        if not normalized or key in values:
            return
        values.add(key)
        getattr(out, field_name).append(Claim(value=value.strip(), normalized=normalized, location=location))

    for regex, converter in DATE_PATTERNS:
        for m in regex.finditer(text):
            add("dates", m.group(0), converter(m), _loc(text, m.start()))

    for m in AMOUNT_RE.finditer(text):
        number = (m.group("num1") or m.group("num2") or "").replace(",", "")
        try:
            amount = float(number)
        except ValueError:
            continue
        raw = m.group(0).strip()
        currency = (m.group("cur1") or m.group("cur2") or "").lower()
        cur = "inr" if currency in ("₹", "rs", "rs.", "inr", "rupees") else (
            "usd" if currency in ("$", "usd", "dollars") else currency)
        add("amounts", raw, f"{cur}:{amount:.2f}", _loc(text, m.start()))

    for m in EMAIL_RE.finditer(text):
        add("contacts", m.group(0), m.group(0).lower(), _loc(text, m.start()))
    for m in PHONE_RE.finditer(text):
        digits = m.group(1)
        # Skip digit runs that are part of an email address or a URL.
        window = text[max(0, m.start() - 3):m.end() + 3].lower()
        if "@" in window or "http" in window:
            continue
        add("contacts", m.group(0).strip(), digits, _loc(text, m.start()))

    for url in extract_urls(text):
        reg = registrable_domain(domain_of(url))
        if reg and "." in reg:
            add("domains", reg, reg, _loc(text, text.find(url)))
    for m in EMAIL_RE.finditer(text):
        reg = registrable_domain(m.group(0).split("@")[-1])
        if reg and "." in reg:
            add("domains", reg, reg, _loc(text, m.start()))

    for m in ORG_RE.finditer(text):
        add("organizations", m.group(1), _org_core(m.group(1)), _loc(text, m.start()))
    lower = text.lower()
    for brand, official in OFFICIAL_DOMAINS.items():
        if len(brand) >= 4 and re.search(rf"\b{re.escape(brand)}\b", lower):
            add("organizations", brand.title(), _org_core(brand), "mentioned in text")

    for m in AFFILIATION_RE.finditer(text):
        claimed = m.group(1).strip(" .,;")
        add("affiliations", claimed, _org_core(claimed), _loc(text, m.start()))

    for m in FROM_RE.finditer(text):
        raw = m.group(1).strip()
        email = EMAIL_RE.search(raw)
        display = EMAIL_RE.sub("", raw).strip(' <>\"')
        value = f"{display} <{email.group(0)}>" if email else raw
        norm = f"{_norm(display)}|{email.group(0).lower()}" if email else _norm(raw)
        add("senders", value, norm, _loc(text, m.start()))

    account = ACCOUNT_RE.search(text)
    for action, pattern in _ACTION_PATTERNS.items():
        m = pattern.search(text)
        if not m:
            continue
        target = ""
        if action in ("pay", "register", "verify") and account:
            target = account.group(1).lower()
        elif action in ("register", "verify"):
            urls = extract_urls(text)
            if urls:
                target = registrable_domain(domain_of(urls[0]))
        elif action == "call":
            phone = PHONE_RE.search(text)
            target = phone.group(1) if phone else ""
        add("instructions", f"{action}: {m.group(0)}", f"{action}:{target}", _loc(text, m.start()))

    if FEE_NONE_RE.search(text):
        add("instructions", FEE_NONE_RE.search(text).group(0), "fee:none", "mentioned in text")
    if FEE_RE.search(text):
        add("instructions", FEE_RE.search(text).group(0), "fee:required", "mentioned in text")

    return out


# --------------------------------------------------------------------------
# Comparison
# --------------------------------------------------------------------------

def similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a.lower(), b.lower()).ratio()


def _conflict(cid, field_name, ctype, severity, confidence, claim_a: Claim, claim_b: Claim,
              explanation, *, suspicious=False, evidence=""):
    return {
        "id": cid, "field": field_name, "type": ctype, "severity": severity,
        "confidence": confidence, "suspicious": suspicious,
        "requires_context": not suspicious,
        "claims": [
            {"item_id": claim_a.location.split("::")[0], "value": claim_a.value, "location": claim_a.location},
            {"item_id": claim_b.location.split("::")[0], "value": claim_b.value, "location": claim_b.location},
        ],
        "explanation": explanation,
        "supporting_evidence": evidence or f"{claim_a.value} <> {claim_b.value}",
    }


def _lookalike_domain(a: str, b: str) -> bool:
    if a == b:
        return False
    if levenshtein(a, b) <= 2 and abs(len(a) - len(b)) <= 2:
        return True
    return similarity(a.split(".")[0], b.split(".")[0]) >= 0.85


def compare_claims(items: list[ExtractedClaims]) -> dict:
    conflicts: list[dict] = []
    comparisons = 0

    def push(*args, **kwargs):
        cid = f"CD{len(conflicts) + 1}"
        item = _conflict(cid, *args, **kwargs)
        conflicts.append(item)

    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            a, b = items[i], items[j]
            comparisons += 1
            a_claims, b_claims = a.all_claims(), b.all_claims()

            # Organisations: different names are only a potential conflict unless a lookalike is found.
            for ca in a_claims["organizations"]:
                for cb in b_claims["organizations"]:
                    sim = similarity(ca.normalized, cb.normalized)
                    if ca.normalized == cb.normalized or sim >= 0.88:
                        continue
                    ctype = "organization_lookalike" if sim >= 0.7 else "organization_difference"
                    suspicious = sim >= 0.7
                    push("organizations", ctype, "Moderate" if suspicious else "Low",
                         "medium" if suspicious else "low",
                         Claim(ca.value, ca.normalized, f"{a.item_id}::{ca.location}"),
                         Claim(cb.value, cb.normalized, f"{b.item_id}::{cb.location}"),
                         ("The organisation names are very similar but not identical. This can be a deliberate lookalike. "
                          "Check the exact registered name.") if suspicious else
                         "The items name different organisations. This is normal for unrelated documents. "
                         "It only matters if both items claim to be from the same party.",
                         suspicious=suspicious, evidence=f"{ca.value} (sim {sim:.2f}) vs {cb.value}")

            # Sender identity: same display name, different address is suspicious.
            for ca in a_claims["senders"]:
                for cb in b_claims["senders"]:
                    if ca.normalized == cb.normalized:
                        continue
                    name_a, _, addr_a = ca.normalized.partition("|")
                    name_b, _, addr_b = cb.normalized.partition("|")
                    same_name = bool(name_a and name_b and similarity(name_a, name_b) >= 0.8)
                    dom_a = registrable_domain(addr_a.split("@")[-1]) if "@" in addr_a else ""
                    dom_b = registrable_domain(addr_b.split("@")[-1]) if "@" in addr_b else ""
                    dom_change = bool(dom_a and dom_b and dom_a != dom_b)
                    push("senders", "sender_identity_conflict", "High" if same_name else "Moderate",
                         "high" if same_name else "medium",
                         Claim(ca.value, ca.normalized, f"{a.item_id}::{ca.location}"),
                         Claim(cb.value, cb.normalized, f"{b.item_id}::{cb.location}"),
                         (f"The same sender name appears with different addresses ({dom_a or 'none'} and {dom_b or 'none'}). "
                          "This is a common impersonation or account-change pattern.") if same_name else
                         "The sender addresses differ between the items. Confirm that both come from the same real sender.",
                         suspicious=same_name and dom_change,
                         evidence=f"{ca.value} vs {cb.value}")

            # Dates: different dates are an ordinary difference unless the same claim is referenced.
            if a_claims["dates"] and b_claims["dates"]:
                da = {c.normalized for c in a_claims["dates"]}
                db = {c.normalized for c in b_claims["dates"]}
                if da.isdisjoint(db):
                    ca = a_claims["dates"][0]
                    cb = b_claims["dates"][0]
                    push("dates", "date_conflict", "Low", "low",
                         Claim(ca.value, ca.normalized, f"{a.item_id}::{ca.location}"),
                         Claim(cb.value, cb.normalized, f"{b.item_id}::{cb.location}"),
                         "The documents mention different dates. This is often normal (issue date vs due date). "
                         "Compare them only if both refer to the same deadline or event.")

            # Amounts: different totals are a potential conflict, not proof of fraud.
            if a_claims["amounts"] and b_claims["amounts"]:
                amounts_a = {c.normalized for c in a_claims["amounts"]}
                amounts_b = {c.normalized for c in b_claims["amounts"]}
                if amounts_a.isdisjoint(amounts_b):
                    ca, cb = a_claims["amounts"][0], b_claims["amounts"][0]
                    push("amounts", "amount_conflict", "Moderate", "medium",
                         Claim(ca.value, ca.normalized, f"{a.item_id}::{ca.location}"),
                         Claim(cb.value, cb.normalized, f"{b.item_id}::{cb.location}"),
                         "The amounts differ. Different totals are common across separate documents. "
                         "They matter when both documents describe the same invoice, order or salary.",
                         suspicious=False)

            # Contacts: shared number/email with a different organisation is fine; lookalike domains matter.
            emails_a = {c.normalized for c in a_claims["contacts"] if "@" in c.normalized}
            emails_b = {c.normalized for c in b_claims["contacts"] if "@" in c.normalized}
            for ea in emails_a:
                for eb in emails_b:
                    if ea == eb or "@" not in ea or "@" not in eb:
                        continue
                    dom_a = ea.split("@")[-1]
                    dom_b = eb.split("@")[-1]
                    if _lookalike_domain(dom_a, dom_b):
                        push("contacts", "contact_lookalike", "High", "high",
                             Claim(ea, ea, f"{a.item_id}::contact"),
                             Claim(eb, eb, f"{b.item_id}::contact"),
                             f"The contact addresses use very similar domains ({dom_a} vs {dom_b}). "
                             "This looks like a lookalike domain, not an ordinary difference.",
                             suspicious=True, evidence=f"{ea} vs {eb}")

            # Domains: lookalike domains are suspicious; different domains are just a difference.
            for ca in a_claims["domains"]:
                for cb in b_claims["domains"]:
                    if ca.normalized == cb.normalized:
                        continue
                    if _lookalike_domain(ca.normalized, cb.normalized):
                        push("domains", "domain_lookalike", "High", "high",
                             Claim(ca.value, ca.normalized, f"{a.item_id}::{ca.location}"),
                             Claim(cb.value, cb.normalized, f"{b.item_id}::{cb.location}"),
                             f"The domains '{ca.value}' and '{cb.value}' are nearly identical. "
                             "One may be a lookalike of the other. Open the real site by typing its address.",
                             suspicious=True, evidence=f"{ca.value} vs {cb.value}")
                    elif ca.normalized.split(".")[0] and _org_core(ca.normalized.split(".")[0]) in {
                        o.normalized for o in b_claims["organizations"]
                    } and cb.normalized.split(".")[0] not in {o.normalized for o in b_claims["organizations"]}:
                        push("domains", "domain_organization_mismatch", "Moderate", "medium",
                             Claim(ca.value, ca.normalized, f"{a.item_id}::{ca.location}"),
                             Claim(cb.value, cb.normalized, f"{b.item_id}::{cb.location}"),
                             "A domain in one item matches an organisation named in the other, but the other "
                             "domain does not. Check which domain the organisation really uses.",
                             suspicious=True, evidence=f"{ca.value} vs {cb.value}")

            # Affiliations: a claim to be certified/approved by an organisation with no supporting domain.
            for ca in a_claims["affiliations"]:
                brand_orgs = {o.normalized for o in a_claims["organizations"]} | {
                    _org_core(b) for b, _ in OFFICIAL_DOMAINS.items()}
                if ca.normalized and ca.normalized not in brand_orgs and a_claims["domains"]:
                    push("affiliations", "affiliation_not_supported", "Low", "low",
                         Claim(ca.value, ca.normalized, f"{a.item_id}::{ca.location}"),
                         Claim("no matching domain or organisation in the same item", "none", f"{a.item_id}::self"),
                         f"The item claims an affiliation with '{ca.value}', but its own domains and organisation "
                         "names do not show that organisation. This is a missing link, not proof of fraud. "
                         "Verify the affiliation on the named organisation's official website.",
                         suspicious=False)

            # Instructions: opposite fee claims, or the same action pointing to different targets.
            instr_a = {c.normalized: c for c in a_claims["instructions"]}
            instr_b = {c.normalized: c for c in b_claims["instructions"]}
            if ("fee:none" in instr_a and "fee:required" in instr_b) or ("fee:none" in instr_b and "fee:required" in instr_a):
                ca = instr_a.get("fee:none") or instr_b.get("fee:none")
                cb = instr_a.get("fee:required") or instr_b.get("fee:required")
                push("instructions", "instruction_conflict", "High", "medium",
                     Claim(ca.value, ca.normalized, f"{a.item_id}::{ca.location}"),
                     Claim(cb.value, cb.normalized, f"{b.item_id}::{cb.location}"),
                     "One item says there is no fee and the other asks for a fee. One of the claims is wrong.",
                     suspicious=True)
            for key_a, ca in instr_a.items():
                action_a, _, target_a = key_a.partition(":")
                for key_b, cb in instr_b.items():
                    action_b, _, target_b = key_b.partition(":")
                    if action_a != action_b or action_a == "fee":
                        continue
                    if target_a and target_b and target_a != target_b:
                        push("instructions", "instruction_conflict", "Moderate", "medium",
                             Claim(ca.value, ca.normalized, f"{a.item_id}::{ca.location}"),
                             Claim(cb.value, cb.normalized, f"{b.item_id}::{cb.location}"),
                             f"Both items ask you to '{action_a}', but the target differs ({target_a} vs {target_b}). "
                             "Confirm the correct target through a separate channel.",
                             suspicious=True, evidence=f"{ca.value} vs {cb.value}")

    suspicious = [c for c in conflicts if c["suspicious"]]
    return {
        "comparisons": comparisons,
        "conflicts": conflicts,
        "summary": {
            "total": len(conflicts),
            "potential_conflicts": len(conflicts),
            "suspicious_conflicts": len(suspicious),
            "by_severity": {s: sum(1 for c in conflicts if c["severity"] == s)
                            for s in ("Critical", "High", "Moderate", "Low")},
        },
        "limitations": [
            "Differences between separate documents can be normal. A low-severity conflict only means the details differ.",
            "This module compares the text and entities it can extract. It does not verify which document is genuine.",
        ],
    }


def compare_items(items: list[dict]) -> dict:
    """items: [{'id': ..., 'content_type': ..., 'text': ...}]"""
    extracted = [extract_claims(str(i.get("id") or f"item{idx + 1}"),
                                i.get("text") or "", i.get("content_type") or "text")
                 for idx, i in enumerate(items)]
    return compare_claims(extracted)
