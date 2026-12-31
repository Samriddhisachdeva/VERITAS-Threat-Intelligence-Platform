"""Phishing and social-engineering detection for emails and pasted text.

Input : raw email text (with or without headers) or plain text.
Output: ``AnalysisResponse`` (see Risk/scoring.py).

This module also holds the public entry points ``analyse_email`` and
``analyse_text`` that combine parsing, sender checks, phishing rules and
scoring.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from Emails.email_parser import ParsedEmail, parse_email
from Emails.sender_checker import check_sender
from Risk.offer_rules import offer_findings
from Risk.scoring import AnalysisResponse, Entities, Finding, build_response, findings_from_url_signals, make_finding
from Risk.severity import OFFICIAL_DOMAINS, domain_of, extract_urls, registrable_domain, url_signals

SOURCE = "emails.phishing_detector"

# (code, type, category, dimension, severity, pattern, explanation, confidence)
_RULES: list[tuple[str, str, str, str, str, str, str, str]] = [
    ("credential_secret", "Request for a password or OTP", "credential", "security", "High",
     r"\b(send|share|provide|confirm|enter|submit|reply\s+with|verify|re-?enter|update)\b[^.\n]{0,60}\b(password|passcode|otp|one[-\s]?time\s+(?:password|code)|pin|cvv|security\s+code|login\s+credentials?)\b",
     "Messages that ask for passwords or one-time codes are almost always phishing. Real services do not ask for them.", "high"),
    ("credential_verify_account", "Request to verify or re-activate an account", "credential", "security", "High",
     r"\b(verify|confirm|validate|re-?activate|unlock|restore|update)\b[^.\n]{0,40}\b(your\s+)?(account|identity|profile|wallet|card|net\s?banking|subscription)\b",
     "Phishing messages often ask you to 'verify' an account through a link. Open the service yourself instead.", "high"),
    ("credential_bank", "Request for bank or card details", "credential", "security", "High",
     r"\b(send|share|provide|confirm|enter|submit|update|verify)\b[^.\n]{0,60}\b(bank\s+details|account\s+number|ifsc|routing\s+number|card\s+number|debit\s+card|credit\s+card|upi\s+(?:id|pin))\b",
     "Banking and card details should only be entered on a verified, official payment page.", "high"),
    ("payment_wire", "Request for a transfer or unusual payment", "payment", "security", "High",
     r"\b(wire\s+transfer|bank\s+transfer|transfer\s+(?:the\s+)?funds?|gift\s+cards?|crypto(?:currency)?|bitcoin|usdt|western\s+union|money\s*gram|upi\s+transfer|pay\s+(?:now|immediately))\b",
     "Payments by transfer, gift card or crypto are hard to reverse. Confirm the request by phone before you pay.", "medium"),
    ("payment_invoice", "Unexpected invoice, payment or refund request", "payment", "security", "Moderate",
     r"\b(outstanding\s+(?:invoice|payment|balance)|unpaid\s+invoice|invoice\s+(?:is\s+)?attached|pending\s+payment|refund\s+(?:is\s+)?(?:pending|approved|available)|claim\s+your\s+refund)\b",
     "Unexpected invoices and refunds are a common bait. Check the request with the organisation through an official channel.", "medium"),
    ("payment_change", "Instruction to change payment details", "payment", "security", "High",
     r"\b(updated?\s+(?:bank|payment|account)\s+details?|new\s+(?:bank|payment)\s+account|change\s+of\s+bank\s+details?|use\s+the\s+following\s+(?:new\s+)?account)\b",
     "Fraudsters often send fake notices about changed bank details. Confirm the change by phone with a person you know.", "high"),
    ("threat_account", "Threat to close or block the account", "language", "security", "High",
     r"\b(account\s+will\s+be\s+(?:suspended|closed|deactivated|blocked|terminated|deleted)|(?:suspended|blocked|closed)\s+within\s+\d+|services?\s+will\s+be\s+(?:discontinued|terminated)|legal\s+action|unauthori[sz]ed\s+(?:login|access|transaction)\s+(?:was\s+)?detected|permanently\s+(?:deleted|suspended))\b",
     "A threat to close your account or start legal action is used to create fear. Do not act through the message.", "medium"),
    ("language_urgency", "Urgent deadline", "language", "trustworthiness", "Moderate",
     r"\b(within\s+24\s+hours?|within\s+48\s+hours?|immediately|urgent(?:ly)?|act\s+now|final\s+(?:notice|warning)|last\s+(?:chance|reminder)|expires?\s+(?:today|soon)|right\s+away|as\s+soon\s+as\s+possible|time[-\s]?sensitive)\b",
     "A short deadline pressures you to act before you check. Treat this as a warning sign.", "medium"),
    ("language_greeting", "Generic greeting", "language", "trustworthiness", "Low",
     r"\b(dear\s+(?:customer|user|client|member|account\s+holder|sir|madam|valued\s+customer)|valued\s+customer|attention\s*:?\s*(?:user|customer|account\s+holder))\b",
     "The message does not use your name. Real organisations usually address you by name, but bulk phishing often does not.", "medium"),
    ("language_prize", "Unexpected prize or reward", "language", "trustworthiness", "High",
     r"\b(you\s+have\s+won|congratulations[!,\s]+you|lucky\s+winner|lottery\s+winner|claim\s+your\s+(?:prize|reward|winnings)|selected\s+as\s+(?:a\s+)?winner|free\s+gift\s+card)\b",
     "Unexpected prize claims are often used to collect fees or personal data.", "high"),
    ("language_guaranteed", "Guaranteed or risk-free promise", "language", "trustworthiness", "Moderate",
     r"\b(guaranteed\s+(?:returns?|profit|income|approval|job|loan)|risk[-\s]?free|100%\s+(?:safe|secure|guaranteed)|double\s+your\s+(?:money|investment))\b",
     "No one can guarantee returns or complete safety. Promises like this are misleading.", "high"),
    ("impersonation_executive", "Executive-style unusual request", "impersonation", "trustworthiness", "Moderate",
     r"\b(are\s+you\s+(?:at\s+your\s+desk|available|free\s+to\s+talk)|i(?:'m|am)\s+(?:in\s+a\s+meeting|busy|travelling)|do\s+not\s+(?:call|tell\s+anyone)|can(?:'t| not)\s+talk\s+(?:right\s+now|on\s+(?:the\s+)?phone)|keep\s+this\s+(?:between\s+us|confidential))\b",
     "Messages that stop you from calling to confirm are a common sign of CEO or manager impersonation.", "medium"),
    ("impersonation_it", "IT or security support impersonation", "impersonation", "trustworthiness", "Moderate",
     r"\b(it\s+(?:department|support|team|helpdesk)|helpdesk|mailbox\s+(?:is\s+full|quota)|storage\s+(?:is\s+)?full|password\s+(?:will\s+)?expire)\b",
     "This message imitates an internal support team. Contact your IT team through the usual internal channel.", "medium"),
    ("claim_authority", "Appeal to government or tax authority", "impersonation", "trustworthiness", "Moderate",
     r"\b(income\s+tax\s+department|tax\s+refund|pan\s+card\s+(?:is\s+)?(?:blocked|suspended)|aadhaar\s+(?:is\s+)?(?:blocked|suspended)|court\s+order|police\s+notice|cyber\s+cell|on\s+behalf\s+of\s+the\s+government)\b",
     "The message uses the name of an authority. Check the claim on the official website before you respond.", "medium"),
]

_COMPILED_RULES = [
    (code, ftype, category, dimension, severity, re.compile(pattern, re.IGNORECASE), explanation, confidence)
    for code, ftype, category, dimension, severity, pattern, explanation, confidence in _RULES
]

_DANGEROUS_ATTACHMENTS = {"exe", "scr", "js", "jse", "vbs", "bat", "cmd", "ps1", "jar", "msi", "lnk", "iso", "img", "apk", "hta", "wsf", "pif", "com"}
_HTML_ATTACHMENTS = {"html", "htm", "svg"}
_ARCHIVE_ATTACHMENTS = {"zip", "rar", "7z"}
_MACRO_ATTACHMENTS = {"docm", "xlsm", "pptm"}
_PHONE_RE = re.compile(r"(?<![\w-])(?:\+?\d{1,3}[\s-]?)?(?:\d{10}|\d{5}[\s-]\d{5})(?![\w-])")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_AMOUNT_RE = re.compile(r"(?i)(?:rs\.?|inr|usd|\$|₹|€|£)\s?\d[\d,]*(?:\.\d{1,2})?|\b\d[\d,]*(?:\.\d{1,2})?\s?(?:rupees|dollars|usd|inr|eur)\b")


@dataclass
class PhishingReport:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    uncertainties: list[str] = field(default_factory=list)


def _around(text: str, start: int, end: int, width: int = 110) -> str:
    return " ".join(text[max(0, start - width):min(len(text), end + width)].split())[:400]


# "Never share your OTP" is advice, not a request.
_NEGATED = re.compile(r"\b(never|do\s+not|don['’]t)\s+(ever\s+)?$", re.IGNORECASE)


def _first_real_match(code, pattern, text):
    for m in pattern.finditer(text):
        if code.startswith("credential") and _NEGATED.search(text[:m.start()]):
            continue
        if code == "clause_confidentiality" and re.search(r"(?i)\b(otp|password|pin|cvv)\b", text[m.start():m.end() + 40]):
            continue
        return m
    return None


def _language_findings(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for code, ftype, category, dimension, severity, pattern, explanation, confidence in _COMPILED_RULES:
        match = _first_real_match(code, pattern, text)
        if not match:
            continue
        findings.append(
            make_finding(
                ftype,
                explanation,
                dimension=dimension,  # type: ignore[arg-type]
                severity=severity,  # type: ignore[arg-type]
                evidence=_around(text, match.start(), match.end()),
                category=category,
                source=SOURCE,
                confidence=confidence,  # type: ignore[arg-type]
            )
        )
    return findings


def _link_findings(parsed: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    if len(parsed.links) > 15:
        findings.append(
            make_finding(
                "Message contains many links",
                f"The message contains {len(parsed.links)} links. A large number of links is common in bulk phishing.",
                dimension="security",
                severity="Low",
                evidence=f"Link count: {len(parsed.links)}",
                category="link",
                source=SOURCE,
                confidence="low",
            )
        )
    seen: set[str] = set()
    for link in parsed.links[:25]:
        if link.url.lower() in seen:
            continue
        seen.add(link.url.lower())

        signals = url_signals(link.url)
        findings.extend(
            findings_from_url_signals(link.url, signals, source=SOURCE, dimension="security", category="link")
        )

        # Visible link text disagrees with the real target.
        shown = (link.text or "").strip()
        shown_urls = extract_urls(shown)
        shown_addr = _EMAIL_RE.search(shown)
        real_host = registrable_domain(domain_of(link.url))
        if shown_urls:
            shown_url = shown_urls[0].replace("hxxp", "http")
            shown_host = registrable_domain(domain_of(shown_url))
            if shown_host and real_host and shown_host != real_host:
                findings.append(
                    make_finding(
                        "Link text does not match destination",
                        f"The visible link text shows '{shown_host}', but the link actually opens '{real_host}'. "
                        "This is a common trick to send you to a different site.",
                        dimension="security",
                        severity="High",
                        evidence=f"Shown: {shown[:120]} -> Real: {link.url[:160]}",
                        category="link",
                        source=SOURCE,
                        confidence="high",
                    )
                )
        elif shown_addr:
            shown_addr_host = registrable_domain(shown_addr.group(0).split("@")[-1].lower())
            if shown_addr_host and real_host and shown_addr_host != real_host:
                findings.append(
                    make_finding(
                        "Link text shows a different email address",
                        f"The link text shows the address '{shown_addr.group(0)}', but the link opens '{real_host}'.",
                        dimension="security",
                        severity="High",
                        evidence=f"Shown: {shown[:120]} -> Real: {link.url[:160]}",
                        category="link",
                        source=SOURCE,
                        confidence="high",
                    )
                )
        # A special case: an email-address-style link whose target is not that address.
        if link.url.lower().startswith("mailto:"):
            continue
    return findings


def _brand_mismatch(parsed: ParsedEmail) -> list[Finding]:
    """Message names a known brand, but its links do not use the brand's domain."""
    if not parsed.links:
        return []
    link_domains = {registrable_domain(domain_of(l.url)) for l in parsed.links if domain_of(l.url)}
    if not link_domains:
        return []
    text = f"{parsed.subject}\n{parsed.body_text}".lower()
    for brand, official in OFFICIAL_DOMAINS.items():
        if len(brand) < 4 or not re.search(rf"\b{re.escape(brand)}\b", text):
            continue
        if link_domains & official:
            continue
        if parsed.from_domain:
            reg = registrable_domain(parsed.from_domain)
            if reg in official:
                continue  # Sender is the real brand; links may go to a partner or tracking site.
        foreign = ", ".join(sorted(link_domains)[:5])
        match = re.search(rf"\b{re.escape(brand)}\b", text)
        evidence = _around(text, match.start(), match.end()) if match else brand
        return [
            make_finding(
                "Brand name does not match link domain",
                f"The message mentions '{brand}', but its links go to '{foreign}', which is not an official "
                f"{brand} domain. This is a strong sign of a fake brand message.",
                dimension="trustworthiness",
                severity="High",
                evidence=f"Text: {evidence} | Link domains: {foreign}",
                category="impersonation",
                source=SOURCE,
                confidence="medium",
            )
        ]
    return []


def _attachment_findings(parsed: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    for name in parsed.attachments:
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if ext in _DANGEROUS_ATTACHMENTS:
            findings.append(
                make_finding(
                    "Risky attachment type",
                    f"The message mentions an attachment named '{name}'. Files of type '.{ext}' can run code "
                    "or install software on your device when opened.",
                    dimension="security",
                    severity="High",
                    evidence=f"Attachment: {name}",
                    category="attachment",
                    source=SOURCE,
                    confidence="high",
                )
            )
        elif ext in _HTML_ATTACHMENTS:
            findings.append(
                make_finding(
                    "HTML attachment",
                    f"The message mentions an HTML attachment ('{name}'). HTML files often contain fake login "
                    "pages that open in your browser.",
                    dimension="security",
                    severity="Moderate",
                    evidence=f"Attachment: {name}",
                    category="attachment",
                    source=SOURCE,
                    confidence="medium",
                )
            )
        elif ext in _MACRO_ATTACHMENTS:
            findings.append(
                make_finding(
                    "Macro-enabled document attachment",
                    f"The message mentions '{name}'. Macro-enabled Office files can contain code that runs when "
                    "you enable macros.",
                    dimension="security",
                    severity="High",
                    evidence=f"Attachment: {name}",
                    category="attachment",
                    source=SOURCE,
                    confidence="high",
                )
            )
        elif ext in _ARCHIVE_ATTACHMENTS:
            findings.append(
                make_finding(
                    "Archive attachment",
                    f"The message mentions a compressed attachment ('{name}'). Archives are often used to hide "
                    "risky files from mail filters.",
                    dimension="security",
                    severity="Low",
                    evidence=f"Attachment: {name}",
                    category="attachment",
                    source=SOURCE,
                    confidence="medium",
                )
            )
    return findings


def detect_phishing(parsed: ParsedEmail) -> PhishingReport:
    """Run phishing rules, link checks, brand checks and attachment checks."""
    report = PhishingReport()
    text = f"{parsed.subject}\n{parsed.body_text}"
    if text.strip():
        report.findings.extend(_language_findings(text))
        report.findings.extend(offer_findings(text, SOURCE))
    report.findings.extend(_link_findings(parsed))
    report.findings.extend(_brand_mismatch(parsed))
    report.findings.extend(_attachment_findings(parsed))

    if parsed.attachments:
        report.notes.append("Attachments mentioned: " + ", ".join(parsed.attachments))
        report.uncertainties.append(
            "Attachments were identified by name only. They were not opened, parsed or scanned."
        )
    report.uncertainties.append(
        "Link checks use the URL structure only. Reputation, redirects and domain age were not checked."
    )
    return report


def _entities(parsed: ParsedEmail, sender_domains: list[str]) -> Entities:
    urls = list(dict.fromkeys([l.url for l in parsed.links]))
    domains: list[str] = list(dict.fromkeys(sender_domains))
    for url in urls:
        host = registrable_domain(domain_of(url))
        if host and host not in domains:
            domains.append(host)
    body = f"{parsed.subject}\n{parsed.body_text}"
    emails: list[str] = []
    for match in _EMAIL_RE.finditer(body):
        addr = match.group(0).lower()
        if addr not in emails:
            emails.append(addr)
        host = registrable_domain(addr.split("@")[-1])
        if host and host not in domains:
            domains.append(host)
    senders = [parsed.from_address] if parsed.from_address else []
    if parsed.reply_to and parsed.reply_to not in senders:
        senders.append(parsed.reply_to)
    phones = list(dict.fromkeys(m.group(0).strip() for m in _PHONE_RE.finditer(body)))
    amounts = list(dict.fromkeys(m.group(0).strip() for m in _AMOUNT_RE.finditer(body)))
    return Entities(
        domains=domains[:50],
        urls=urls[:50],
        emails=emails[:50],
        senders=senders,
        phones=phones[:20],
        amounts=amounts[:20],
        attachments=list(parsed.attachments),
    )


def _analyse_parsed(parsed: ParsedEmail, content_type: str, source: dict) -> AnalysisResponse:
    sender = check_sender(parsed)
    phish = detect_phishing(parsed)
    findings = sender.findings + phish.findings
    notes = sender.notes + phish.notes + list(parsed.warnings)
    uncertainties = sender.uncertainties + phish.uncertainties
    if content_type == "text":
        uncertainties = [u for u in uncertainties if not u.startswith("No sender header")]

    evidence_available = {
        "authenticity": bool(parsed.has_headers),
        "trustworthiness": bool((parsed.from_address or parsed.body_text.strip())),
        "security": bool(parsed.body_text.strip() or parsed.links),
    }
    response = build_response(
        content_type=content_type,
        findings=findings,
        entities=_entities(parsed, sender.domains),
        source=source,
        evidence_available=evidence_available,
        uncertainties=uncertainties,
        notes=notes,
    )
    # Extra sender context is useful for the report screen and for Part 2 correlation.
    response.source.update(
        {
            "sender": parsed.from_address or None,
            "sender_name": parsed.from_name or None,
            "sender_domain": parsed.from_domain or None,
            "reply_to": parsed.reply_to or None,
            "subject": parsed.subject or None,
        }
    )
    response.notes.append("Authentication results: " + (str(sender.auth) if sender.auth.get("spf") or sender.auth.get("dkim") or sender.auth.get("dmarc") else "not supplied"))
    from detection.pipeline import apply_to_response

    return apply_to_response(
        response,
        f"{parsed.subject}\n{parsed.body_text}",
        metadata={"auth_results": sender.auth},
        links=[{"url": l.url, "text": l.text} for l in parsed.links],
        attachments=list(parsed.attachments),
        extra={
            "from_address": parsed.from_address,
            "from_name": parsed.from_name,
            "reply_to": parsed.reply_to,
            "return_path": parsed.return_path,
            "sender_domain": parsed.from_domain,
            "auth_results": sender.auth,
        },
    )


def analyse_email(raw_email: str) -> AnalysisResponse:
    """Analyse a pasted email (headers optional)."""
    raw = raw_email or ""
    parsed = parse_email(raw)
    response = _analyse_parsed(
        parsed,
        "email",
        {"filename": None, "input_type": "pasted_email", "size_bytes": len(raw.encode("utf-8")),
         "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest()},
    )
    return response


def analyse_text(text: str) -> AnalysisResponse:
    """Analyse a pasted text message or chat message (no headers)."""
    raw = text or ""
    parsed = ParsedEmail(raw=raw, body=raw, body_text=raw, warnings=["This input was analysed as plain text. No email headers were present."])
    parsed.links = _text_links(raw)
    parsed.attachments = []
    return _analyse_parsed(
        parsed,
        "text",
        {"filename": None, "input_type": "pasted_text", "size_bytes": len(raw.encode("utf-8")),
         "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest()},
    )


def _text_links(text: str) -> list:
    from Emails.email_parser import ParsedLink

    links: list[ParsedLink] = []
    for url in extract_urls(text):
        links.append(ParsedLink(url=url, text="", origin="body"))
    return links


__all__ = ["analyse_email", "analyse_text", "detect_phishing", "parse_email"]
