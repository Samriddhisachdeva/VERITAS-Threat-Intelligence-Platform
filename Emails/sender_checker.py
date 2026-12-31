"""Sender, domain and authentication checks for email.

Works only on what the message itself contains: From, Reply-To, Return-Path
and any Authentication-Results / Received-SPF header that the receiving
mail server added. It does not contact DNS, WHOIS or reputation services.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from Emails.email_parser import ParsedEmail
from Risk.scoring import Finding, make_finding
from Risk.severity import OFFICIAL_DOMAINS, domain_of, registrable_domain, url_signals

SOURCE = "emails.sender_checker"

FREE_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "outlook.com",
    "hotmail.com", "live.com", "msn.com", "icloud.com", "rediffmail.com",
    "proton.me", "protonmail.com", "aol.com", "zoho.com", "yandex.com",
}
_EMAIL_IN_NAME_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


@dataclass
class SenderReport:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    uncertainties: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    senders: list[str] = field(default_factory=list)
    auth: dict = field(default_factory=dict)
    looks_verified: bool = False


def _brand_in(text: str) -> list[tuple[str, set[str]]]:
    found: list[tuple[str, set[str]]] = []
    lower = (text or "").lower()
    for brand, official in OFFICIAL_DOMAINS.items():
        if len(brand) < 4:
            continue
        if re.search(rf"\b{re.escape(brand)}\b", lower):
            found.append((brand, official))
    return found


def check_sender(parsed: ParsedEmail) -> SenderReport:
    """Check the sender identity, domain and authentication results."""
    report = SenderReport(auth=parsed.auth.as_dict())
    from_addr = parsed.from_address
    from_domain = parsed.from_domain
    reg = registrable_domain(from_domain) if from_domain else ""

    if not parsed.has_headers or not from_addr:
        report.uncertainties.append(
            "No sender header was supplied, so sender identity and authentication checks did not run."
        )
        return report

    report.senders.append(from_addr)
    if reg:
        report.domains.append(reg)

    # 1. Display name hides a different email address ("billing@bank.com <attacker@mail.ru>").
    shown_addresses = _EMAIL_IN_NAME_RE.findall(parsed.from_name or "")
    for shown in shown_addresses:
        if shown.lower() != from_addr:
            report.findings.append(
                make_finding(
                    "Display name shows a different email address",
                    f"The sender name shows '{shown}', but the real address is '{from_addr}'. "
                    "Mail apps often show only the name, so this is a common impersonation trick.",
                    dimension="trustworthiness",
                    severity="High",
                    evidence=f"From: {parsed.from_name} <{from_addr}>",
                    category="impersonation",
                    source=SOURCE,
                    confidence="high",
                )
            )

    # 2. Display name uses a trusted brand, but the domain is not the brand's domain.
    official_all = set().union(*OFFICIAL_DOMAINS.values())
    for brand, official in _brand_in(parsed.from_name):
        if reg in official or any(from_domain == d or from_domain.endswith("." + d) for d in official):
            continue
        report.findings.append(
            make_finding(
                "Sender name imitates a trusted brand",
                f"The sender name uses '{brand}', but the email address is at '{reg or from_domain}', "
                f"which is not an official {brand} domain.",
                dimension="trustworthiness",
                severity="High",
                evidence=f"From: {parsed.from_name} <{from_addr}>",
                category="impersonation",
                source=SOURCE,
                confidence="high",
            )
        )
        break

    # 3. Lookalike, punycode or risky-TLD sender domain (structure checks only).
    if from_domain:
        for sig in url_signals("https://" + from_domain):
            if sig["code"] in {
                "url_ip_literal", "url_punycode", "url_brand_subdomain", "url_brand_lookalike",
                "url_brand_typo", "url_suspicious_tld", "url_userinfo", "url_many_subdomains",
                "url_odd_port",
            }:
                report.findings.append(
                    make_finding(
                        "Suspicious sender domain: " + sig["type"],
                        sig["explanation"],
                        dimension="trustworthiness",
                        severity=sig["severity"],
                        evidence=f"Sender domain: {from_domain}",
                        category="impersonation",
                        source=SOURCE,
                        confidence="high",
                    )
                )

    # 4. Reply-To goes somewhere else than the sender.
    if parsed.reply_to:
        reply_domain = parsed.reply_to.rsplit("@", 1)[-1]
        reply_reg = registrable_domain(reply_domain)
        if reply_reg and reg and reply_reg != reg:
            sev = "High" if reply_reg in FREE_MAIL_DOMAINS else "Moderate"
            report.findings.append(
                make_finding(
                    "Reply-To points to a different domain",
                    f"Replies would go to '{parsed.reply_to}', not to the sender at '{from_addr}'. "
                    "This is common when an attacker uses a real-looking address but wants your reply.",
                    dimension="trustworthiness",
                    severity=sev,
                    evidence=f"From: {from_addr} | Reply-To: {parsed.reply_to}",
                    category="impersonation",
                    source=SOURCE,
                    confidence="high",
                )
            )
        if reply_reg:
            report.domains.append(reply_reg)

    # 5. Return-Path differs from the sender (envelope spoofing indicator).
    if parsed.return_path and "@" in parsed.return_path and reg:
        rp_reg = registrable_domain(parsed.return_path.rsplit("@", 1)[-1])
        if rp_reg and rp_reg != reg:
            report.findings.append(
                make_finding(
                    "Return-Path differs from the sender",
                    f"The envelope sender belongs to '{rp_reg}', not '{reg}'. Bounce handling and the visible "
                    "sender differ, which happens with spoofed or mailing-list mail.",
                    dimension="authenticity",
                    severity="Moderate",
                    evidence=f"From: {from_addr} | Return-Path: {parsed.return_path}",
                    category="inconsistency",
                    source=SOURCE,
                    confidence="medium",
                )
            )
            report.domains.append(rp_reg)

    # 6. SPF / DKIM / DMARC results that the message already carries.
    auth = parsed.auth
    auth_labels = {"spf": "SPF", "dkim": "DKIM", "dmarc": "DMARC"}
    passed = 0
    checked = 0
    if auth.present:
        for key in ("spf", "dkim", "dmarc"):
            result = getattr(auth, key)
            label = auth_labels[key]
            if not result:
                continue
            if result == "signed":
                report.notes.append("A DKIM signature header is present. This module does not verify the signature.")
                continue
            checked += 1
            if result == "pass":
                passed += 1
                report.notes.append(f"{label}: pass (as reported by the receiving mail server).")
            elif result == "fail":
                report.findings.append(
                    make_finding(
                        f"{label} authentication failed",
                        f"The {label} check reported '{result}'. The message may be forged or sent through "
                        "an unauthorised server.",
                        dimension="authenticity",
                        severity="High",
                        evidence=f"Authentication-Results: {label}={result}",
                        category="auth",
                        source=SOURCE,
                        confidence="high",
                    )
                )
            elif result in ("softfail",):
                report.findings.append(
                    make_finding(
                        f"{label} authentication soft-failed",
                        f"The {label} check reported 'softfail'. The sending server is probably not authorised "
                        "for this domain.",
                        dimension="authenticity",
                        severity="Moderate",
                        evidence=f"Authentication-Results: {label}={result}",
                        category="auth",
                        source=SOURCE,
                        confidence="medium",
                    )
                )
            elif result in ("neutral", "none", "temperror", "permerror"):
                report.findings.append(
                    make_finding(
                        f"{label} authentication not confirmed",
                        f"The {label} check reported '{result}'. The domain does not prove that this server "
                        "may send its mail.",
                        dimension="authenticity",
                        severity="Low",
                        evidence=f"Authentication-Results: {label}={result}",
                        category="auth",
                        source=SOURCE,
                        confidence="medium",
                    )
                )
            else:
                report.notes.append(f"{label}: {result}")
    if checked == 0:
        report.uncertainties.append(
            "No SPF, DKIM or DMARC results were supplied with the message. "
            "Authentication was not verified. Paste the full email headers (Authentication-Results) for this check."
        )
    elif passed == checked and checked >= 2:
        report.looks_verified = True
        report.notes.append("The supplied authentication results passed. This shows the domain is authorised, not that the content is safe.")

    if reg in FREE_MAIL_DOMAINS:
        report.notes.append(f"The sender uses a free mail service ('{reg}').")
    if reg in official_all:
        report.notes.append(f"The sender domain '{reg}' belongs to a known organisation.")
    return report
