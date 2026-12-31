"""Document analysis: suspicious clauses, misleading language, links and metadata.

Input: file name + raw bytes (PDF or DOCX).
Output: ``AnalysisResponse`` (see Risk/scoring.py).

All rules are deterministic pattern checks. Each finding carries the matched
text as evidence and a plain-language explanation.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from Risk.offer_rules import offer_findings
from Documents.extract import ExtractedDocument, ExtractionError, extract_document
from Risk.scoring import AnalysisResponse, Entities, Finding, build_response, findings_from_url_signals, make_finding
from Risk.severity import OFFICIAL_DOMAINS, domain_of, extract_urls, registrable_domain, url_signals
from Documents.upload import UploadValidationError

SOURCE = "documents.document_analyser"

# --------------------------------------------------------------------------
# Clause and language rules
# rule = (code, type, category, dimension, severity, pattern, explanation, confidence)
# --------------------------------------------------------------------------

_RULES: list[tuple[str, str, str, str, str, str, str, str]] = [
    # --- Legal / contractual clauses -------------------------------------
    ("clause_irrevocable", "Irrevocable or binding waiver", "clause", "trustworthiness", "High",
     r"\b(irrevocabl[ey]|waive[sd]?\s+(?:all\s+|any\s+)?(?:your\s+|the\s+)?rights?|binding\s+arbitration)\b",
     "This clause limits your right to dispute, cancel or go to court. Read it before you sign.", "high"),
    ("clause_no_refund", "No-refund clause", "clause", "trustworthiness", "Moderate",
     r"\b(non[-\s]?refundable|no\s+refunds?\s+(?:will|shall|can)\s+be\s+(?:given|issued|made)|no\s+refunds?\s+under\s+any)\b",
     "The document says payments cannot be returned. Make sure you accept this before paying.", "high"),
    ("clause_sole_discretion", "One-sided discretion clause", "clause", "trustworthiness", "Moderate",
     r"\b(sole\s+(?:and\s+absolute\s+)?discretion|without\s+(?:any\s+)?liability\s+whatsoever)\b",
     "The other party can decide alone without giving a reason or taking responsibility.", "medium"),
    ("clause_without_notice", "Change without notice", "clause", "trustworthiness", "Moderate",
     r"\b(without\s+(?:prior\s+|any\s+)?notice|reserves?\s+the\s+right\s+to\s+(?:change|amend|modify|terminate|cancel)|automatically\s+renew\w*)\b",
     "The terms or charges can change, or the agreement can renew, without asking you first.", "medium"),
    ("clause_penalty", "Large penalty or damages clause", "clause", "trustworthiness", "Moderate",
     r"\b(liquidated\s+damages|penalty\s+of\s+(?:up\s+to\s+)?(?:rs\.?|inr|usd|\$|₹|€|£)?\s*[\d,]+|forfeit\w*\s+(?:all|your)\s+(?:deposit|payment|fee))\b",
     "The document sets a fixed penalty or loss of money. Check whether it is fair and lawful.", "medium"),
    ("clause_no_liability", "Broad exclusion of liability", "clause", "trustworthiness", "Moderate",
     r"\b(not\s+(?:be\s+)?(?:liable|responsible)\s+for\s+(?:any|all)\s+(?:loss|damage|claim)|no\s+liability\s+(?:whatsoever|is\s+accepted))\b",
     "The other party refuses responsibility for losses, even if they cause them.", "medium"),
    ("clause_accuracy_consent", "Waiver of accuracy claims", "clause", "trustworthiness", "Moderate",
     r"\b(you\s+(?:confirm|acknowledge|agree)\s+that\s+you\s+have\s+not\s+relied|no\s+representations?\s+(?:or\s+warranties?)?\s*(?:have\s+been\s+)?made)\b",
     "You would give up the right to rely on statements made by the other party.", "medium"),
    ("clause_confidentiality", "Secrecy instruction", "clause", "trustworthiness", "Moderate",
     r"\b(do\s+not\s+(?:disclose|share|inform|tell)|keep\s+this\s+(?:strictly\s+)?confidential|between\s+(?:you\s+and\s+(?:me|us)|ourselves)\s+only|must\s+not\s+be\s+shared)\b",
     "The document asks you to keep the arrangement secret. Real organisations rarely ask for secrecy from the person paying them.", "medium"),

    # --- Credential and payment requests ---------------------------------
    ("credential_secret", "Request for a password or OTP", "credential", "security", "High",
     r"\b(send|share|provide|confirm|enter|submit|reply\s+with|quote|verify|re-?enter|update)\b[^.\n]{0,60}\b(password|passcode|otp|one[-\s]?time\s+(?:password|code)|pin|cvv|security\s+code)\b",
     "Legitimate organisations do not ask you to send passwords or one-time codes. This is a common account-takeover trap.", "high"),
    ("credential_bank", "Request for bank or card details", "credential", "security", "High",
     r"\b(send|share|provide|confirm|enter|submit|update|verify)\b[^.\n]{0,60}\b(bank\s+details|account\s+number|ifsc|routing\s+number|card\s+number|debit\s+card|credit\s+card|net\s+banking|upi\s+(?:id|pin))\b",
     "The document asks for banking or card details. Share these only inside a verified, official payment page.", "high"),
    ("payment_wire", "Request for a transfer or unusual payment", "payment", "security", "High",
     r"\b(wire\s+transfer|bank\s+transfer|transfer\s+(?:the\s+)?funds?\s+(?:immediately|today|now)|gift\s+cards?|crypto(?:currency)?\s+wallet|bitcoin|usdt|western\s+union|money\s*gram)\b",
     "Requests for transfers, gift cards or crypto are hard to reverse and are often used in fraud.", "medium"),
    ("payment_advance", "Advance or processing fee demand", "payment", "security", "Moderate",
     r"\b(processing\s+fee|advance\s+(?:payment|fee)|clearance\s+(?:fee|charge)|handling\s+charge|refundable\s+deposit\s+of)\b",
     "A request to pay a fee before you receive money or a prize is a common scam pattern.", "medium"),
    ("payment_change", "Instruction to change payment details", "payment", "security", "High",
     r"\b(updated?\s+(?:bank|payment|account)\s+details?|new\s+(?:bank|payment)\s+account|change\s+of\s+bank\s+details?|use\s+the\s+following\s+(?:new\s+)?account)\b",
     "Fraudsters often send fake notices about changed bank details. Confirm the change by phone with a person you know.", "high"),

    # --- Urgency, threats and misleading claims --------------------------
    ("urgency_deadline", "Urgent deadline", "language", "trustworthiness", "Moderate",
     r"\b(within\s+24\s+hours?|within\s+48\s+hours?|immediately|urgent(?:ly)?|act\s+now|final\s+(?:notice|warning)|last\s+(?:chance|reminder)|urgent\s+action|expires?\s+(?:today|in\s+\d+\s+hours?)|failure\s+to\s+(?:comply|respond|pay)\s+will)\b",
     "A short deadline pressures you to act before you check. Treat this as a warning sign.", "medium"),
    ("threat_account", "Threat of account loss or legal action", "language", "security", "High",
     r"\b(account\s+will\s+be\s+(?:suspended|closed|deactivated|blocked|terminated)|legal\s+action|unauthori[sz]ed\s+(?:login|access|transaction)\s+(?:was\s+)?detected|immediate\s+(?:suspension|termination)|services?\s+will\s+be\s+discontinued)\b",
     "Threatening to close an account or start legal action is a common way to scare people into paying or sharing data.", "medium"),
    ("claim_guaranteed", "Guaranteed or risk-free promise", "language", "trustworthiness", "Moderate",
     r"\b(guaranteed\s+(?:returns?|profit|income|approval|job|loan)|risk[-\s]?free|100%\s+(?:safe|secure|guaranteed|refund)|double\s+your\s+(?:money|investment))\b",
     "No one can guarantee returns or complete safety. Promises like this are misleading.", "high"),
    ("claim_prize", "Unexpected prize or lottery claim", "language", "trustworthiness", "High",
     r"\b(you\s+have\s+won|congratulations[!,\s]+you|lucky\s+winner|lottery\s+winner|claim\s+your\s+(?:prize|reward|winnings)|selected\s+as\s+(?:a\s+)?winner)\b",
     "Unexpected prize claims are often used to collect fees or personal data.", "high"),
    ("claim_authority", "Appeal to government or tax authority", "impersonation", "trustworthiness", "Moderate",
     r"\b(on\s+behalf\s+of\s+the\s+government|income\s+tax\s+department|tax\s+refund|pan\s+card\s+(?:is\s+)?(?:blocked|suspended)|aadhaar\s+(?:is\s+)?(?:blocked|suspended)|court\s+order|police\s+notice|cyber\s+cell)\b",
     "The document uses the name of an authority. Check its source on the official website before you respond.", "medium"),
    ("claim_confidential_offer", "Pressure to keep the deal secret", "impersonation", "trustworthiness", "Moderate",
     r"\b(do\s+not\s+tell\s+anyone|don't\s+tell\s+anyone|keep\s+this\s+offer\s+secret|this\s+is\s+a\s+confidential\s+(?:business\s+)?proposal)\b",
     "Legitimate offers do not ask you to hide them from other people. Discuss large payments with someone you trust.", "medium"),
]

_COMPILED_RULES = [
    (code, ftype, category, dimension, severity, re.compile(pattern, re.IGNORECASE), explanation, confidence)
    for code, ftype, category, dimension, severity, pattern, explanation, confidence in _RULES
]

_PHONE_RE = re.compile(r"(?<![\w-])(?:\+?\d{1,3}[\s-]?)?(?:\d{10}|\d{5}[\s-]\d{5})(?![\w-])")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_AMOUNT_RE = re.compile(r"(?i)(?:rs\.?|inr|usd|\$|₹|€|£)\s?\d[\d,]*(?:\.\d{1,2})?|\b\d[\d,]*(?:\.\d{1,2})?\s?(?:rupees|dollars|usd|inr|eur)\b")
_MAX_LINK_CHECKS = 40


def _evidence_around(text: str, start: int, end: int, width: int = 110) -> str:
    left = max(0, start - width)
    right = min(len(text), end + width)
    return " ".join(text[left:right].split())[:400]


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


def _rule_findings(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for code, ftype, category, dimension, severity, pattern, explanation, confidence in _COMPILED_RULES:
        match = _first_real_match(code, pattern, text)
        if match:
            findings.append(
                make_finding(
                    ftype,
                    explanation,
                    dimension=dimension,  # type: ignore[arg-type]
                    severity=severity,  # type: ignore[arg-type]
                    evidence=_evidence_around(text, match.start(), match.end()),
                    category=category,
                    source=SOURCE,
                    confidence=confidence,  # type: ignore[arg-type]
                )
            )
    return findings


def _link_checks(doc: ExtractedDocument) -> list[Finding]:
    findings: list[Finding] = []
    checked: set[str] = set()
    for link in doc.links[:_MAX_LINK_CHECKS]:
        url = link.url.strip()
        if not url or url.lower().startswith(("mailto:", "tel:", "#")):
            continue
        key = url.lower()
        if key in checked:
            continue
        checked.add(key)
        signals = url_signals(url)
        findings.extend(
            findings_from_url_signals(
                url, signals, source=SOURCE, dimension="security", context=link.context, category="link"
            )
        )

        # Link text / destination mismatch: visible text names one site, the link goes to another.
        display = (link.context or "").strip()
        display_url_match = re.search(r"(?i)(?:https?://|www\.)[^\s<>\"']+", display)
        display_text = display_url_match.group(0) if display_url_match else None
        if display_text:
            shown_host = domain_of(display_text)
            real_host = domain_of(url)
            if shown_host and real_host and registrable_domain(shown_host) != registrable_domain(real_host):
                findings.append(
                    make_finding(
                        "Link text does not match destination",
                        f"The visible link text shows '{shown_host}', but the link actually opens '{real_host}'. "
                        "This is a common trick to send you to a different site.",
                        dimension="security",
                        severity="High",
                        evidence=f"Shown: {display_text[:120]} -> Real: {url[:160]} ({link.location})",
                        category="link",
                        source=SOURCE,
                        confidence="high",
                    )
                )
    return findings


def _brand_domain_mismatch(doc: ExtractedDocument) -> list[Finding]:
    """Flag a document that names a known brand but links only to other domains."""
    text_lower = doc.text.lower()
    link_domains = {registrable_domain(domain_of(l.url)) for l in doc.links if domain_of(l.url)}
    if not link_domains:
        return []
    findings: list[Finding] = []
    for brand, official in OFFICIAL_DOMAINS.items():
        if len(brand) < 4:
            continue
        if not re.search(rf"\b{re.escape(brand)}\b", text_lower):
            continue
        for match in re.finditer(rf"\b{re.escape(brand)}\b", text_lower):
            evidence = _evidence_around(doc.text, match.start(), match.end())
            break
        if link_domains & official:
            continue
        foreign = ", ".join(sorted(link_domains)[:5])
        findings.append(
            make_finding(
                "Brand name does not match link domain",
                f"The document mentions '{brand}', but its links go to '{foreign}', which is not an official "
                f"{brand} domain. Confirm the document came from the real organisation.",
                dimension="trustworthiness",
                severity="Moderate",
                evidence=f"Text: {evidence} | Link domains: {foreign}",
                category="inconsistency",
                source=SOURCE,
                confidence="medium",
            )
        )
        break  # one brand-mismatch finding is enough
    return findings


def _metadata_findings(doc: ExtractedDocument) -> list[Finding]:
    findings: list[Finding] = []
    meta: dict[str, Any] = doc.metadata or {}
    created = meta.get("creation_date")
    modified = meta.get("modification_date")
    if created and modified and isinstance(created, str) and isinstance(modified, str):
        if created[:19] > modified[:19]:
            findings.append(
                make_finding(
                    "Metadata dates are out of order",
                    "The document says it was created after it was last modified. This can happen when "
                    "metadata is edited by hand or when files are copied between tools.",
                    dimension="authenticity",
                    severity="Low",
                    evidence=f"created={created} modified={modified}",
                    category="metadata",
                    source=SOURCE,
                    confidence="medium",
                )
            )
    if doc.file_type == "pdf" and not meta.get("producer") and not meta.get("creator"):
        findings.append(
            make_finding(
                "PDF producer metadata is missing",
                "The PDF has no producer or creator tool recorded. Metadata may have been removed. "
                "Many legitimate tools do this, so this is a weak indicator only.",
                dimension="authenticity",
                severity="Low",
                evidence="producer=null creator=null",
                category="metadata",
                source=SOURCE,
                confidence="low",
                weight=0.6,
            )
        )
    return findings


def _entities(doc: ExtractedDocument) -> Entities:
    urls = [l.url for l in doc.links]
    urls += [u for u in extract_urls(doc.text) if u not in urls]
    domains: list[str] = []
    for url in urls:
        host = registrable_domain(domain_of(url))
        if host and host not in domains:
            domains.append(host)
    emails: list[str] = []
    for match in _EMAIL_RE.finditer(doc.text):
        addr = match.group(0).lower()
        if addr not in emails:
            emails.append(addr)
        host = registrable_domain(addr.split("@")[-1])
        if host and host not in domains:
            domains.append(host)
    phones = list(dict.fromkeys(m.group(0).strip() for m in _PHONE_RE.finditer(doc.text)))
    amounts = list(dict.fromkeys(m.group(0).strip() for m in _AMOUNT_RE.finditer(doc.text)))
    return Entities(
        domains=domains[:50],
        urls=list(dict.fromkeys(urls))[:50],
        emails=emails[:50],
        senders=[],
        phones=phones[:20],
        amounts=amounts[:20],
        attachments=[],
        other=[doc.filename],
    )


def analyse_extracted(doc: ExtractedDocument, sha256: str | None = None) -> AnalysisResponse:
    """Analyse an already extracted document and build the response."""
    findings: list[Finding] = []
    if doc.text.strip():
        findings.extend(_rule_findings(doc.text))
        findings.extend(offer_findings(doc.text, SOURCE))
        findings.extend(_brand_domain_mismatch(doc))
    findings.extend(_link_checks(doc))
    findings.extend(_metadata_findings(doc))

    uncertainties: list[str] = []
    if not doc.text.strip():
        uncertainties.append("No text could be extracted. Text checks did not run. The file may be a scanned image.")
    if any("long" in w.lower() for w in doc.warnings):
        uncertainties.append("The document is long. Text checks ran only on the first part.")
    if any(f.category == "metadata" for f in findings):
        uncertainties.append("Metadata can be edited or removed by anyone. Metadata findings are indicators, not proof.")
    uncertainties.append("This module reads the file as data only. It does not run antivirus, macro or sandbox checks.")
    if doc.metadata.get("has_signature"):
        uncertainties.append("The PDF contains a digital signature field. This module does not verify the signature.")
        uncertainties.append("Digital signature presence is recorded but not validated.")

    notes: list[str] = []
    for warning in doc.warnings:
        notes.append(warning)
    if doc.metadata.get("author"):
        notes.append(f"Document author metadata: {doc.metadata['author']}")
    if doc.metadata.get("has_signature"):
        notes.append("A digital signature field is present. Its validity was not checked.")
    notes.append(f"Pages: {doc.page_count or 'n/a'} | Text length: {len(doc.text)} characters | Links: {len(doc.links)}")

    evidence_available = {
        "authenticity": True,
        "security": bool(doc.text.strip() or doc.links),
        "trustworthiness": bool(doc.text.strip()),
    }
    response = build_response(
        content_type="document",
        findings=findings,
        entities=_entities(doc),
        source={
            "filename": doc.filename,
            "file_type": doc.file_type,
            "size_bytes": None,
            "sha256": sha256,
        },
        evidence_available=evidence_available,
        uncertainties=uncertainties,
        notes=notes,
    )
    from detection.pipeline import apply_to_response

    return apply_to_response(
        response,
        doc.text,
        metadata=doc.metadata or {},
        links=[{"url": l.url, "text": getattr(l, "context", "")} for l in doc.links],
    )


def analyse_document(filename: str, data: bytes) -> AnalysisResponse:
    """Main entry point for Part 1 document analysis.

    Raises ``UploadValidationError`` for bad uploads and ``ExtractionError``
    when a valid file cannot be read.
    """
    doc = extract_document(filename, data)
    sha256 = hashlib.sha256(data).hexdigest()
    response = analyse_extracted(doc, sha256)
    response.source["size_bytes"] = len(data)
    return response


__all__ = ["analyse_document", "analyse_extracted", "UploadValidationError", "ExtractionError"]
