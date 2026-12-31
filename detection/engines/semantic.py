"""Context-aware semantic analysis.

A keyword match is never enough on its own. This engine looks at the
sentence around each cue and only raises a finding when cues combine in a
risky way, or when a claim contradicts another part of the same text.
Legitimate urgent messages (for example a real password-expiry notice with
no request, threat or payment) do not raise a finding.
"""
from __future__ import annotations

import re

from detection.base import DetectionContext, Detector
from detection.registry import register
from Risk.scoring import Finding, make_finding
from Risk.severity import OFFICIAL_DOMAINS, domain_of, registrable_domain

SENT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")

CUES = {
    "urgency": re.compile(
        r"\b(urgent(?:ly)?|immediately|act now|right away|as soon as possible|"
        r"within \d+ (?:hours?|minutes?|days?)|last chance|final notice|"
        r"expires? (?:today|soon)|immediate action|time[- ]sensitive)\b", re.I),
    "threat": re.compile(
        r"\b(account\s+(?:will|may|can)\s+be\s+(?:suspended|closed|blocked|terminated|deleted)|"
        r"legal\s+action|court\s+action|penalt(?:y|ies)|suspend(?:ed|ion)?|terminate[ds]?|"
        r"lose\s+(?:your\s+)?access|permanently\s+(?:blocked|deleted)|unauthori[sz]ed\s+access)\b", re.I),
    "credential": re.compile(
        r"\b(?:send|share|provide|confirm|enter|submit|reply\s+with|verify|update)\b[^.\n]{0,60}?"
        r"\b(?:password|passcode|otp|one[- ]time\s+(?:code|password)|pin|cvv|"
        r"card\s+number|bank\s+details|account\s+number|ifsc|upi\s+pin|login\s+details|seed\s+phrase|"
        r"six[- ]digit\s+(?:code|number)|\d[- ]digit\s+(?:code|number)|"
        r"(?:code|number)\s+we\s+(?:texted|sent)|verification\s+code|security\s+code)\b", re.I),
    "verification": re.compile(
        r"\b(?:verify|confirm|validate|re-?activate|unlock|restore)\b[^.\n]{0,40}"
        r"\b(?:your\s+)?(?:account|identity|profile|wallet|card|subscription|locker|access)\b", re.I),
    "payment": re.compile(
        r"\b(?:wire\s+transfer|bank\s+transfer|transfer\s+(?:the\s+)?funds?|send\s+money|"
        r"pay\s+(?:now|immediately|today)|payment\s+of|pay\s+(?:rs\.?|inr|₹|\$)?\s?[\d,]+|"
        r"gift\s+card|crypto(?:currency)?|bitcoin|usdt|western\s+union|upi\s+transfer|"
        r"invoice|registration\s+fee|processing\s+fee)\b", re.I),
    "secrecy": re.compile(
        r"\b(do\s+not\s+tell|don['’]t\s+tell|keep\s+this\s+(?:confidential|secret|between\s+us)|"
        r"between\s+us|do\s+not\s+call|can['’]?t\s+talk\s+on\s+(?:the\s+)?phone)\b", re.I),
    "impersonation": re.compile(
        r"\b(income\s+tax\s+department|tax\s+authority|police|cyber\s+cell|court\s+notice|"
        r"government\s+of|ministry\s+of|bank\s+security|it\s+(?:support|department|team)|"
        r"helpdesk|paypal|amazon|microsoft|google|apple|sbi|hdfc|icici|axis|netflix|linkedin|"
        r"dhl|fedex|irs|aadhaar|pan\s+card)\b", re.I),
    "generic_greeting": re.compile(
        r"\b(dear\s+(?:customer|user|client|member|account\s+holder|sir|madam)|valued\s+customer|"
        r"dear\s+candidate|dear\s+student)\b", re.I),
    "reward": re.compile(
        r"\b(you\s+have\s+won|congratulations|lottery|prize|reward|selected\s+as\s+(?:a\s+)?winner|"
        r"guaranteed\s+(?:returns?|profit|income|job|certificate))\b", re.I),
    "fee": re.compile(
        r"\b(registration\s+fee|processing\s+fee|advance\s+(?:payment|fee)|clearance\s+fee|"
        r"pay\s+(?:rs\.?|inr|₹|\$)?\s?[\d,]+|transfer\s+(?:rs\.?|inr|₹|\$)?\s?[\d,]+)\b", re.I),
    "new_account": re.compile(
        r"\b(new\s+(?:bank\s+)?account|updated\s+(?:bank|payment|account)\s+details?|"
        r"payment\s+details\s+(?:have\s+)?changed|use\s+the\s+following\s+account)\b", re.I),
}

NEGATION = re.compile(r"\b(never|do\s+not|don['’]t|will\s+not|won['’]t)\s+(?:ever\s+)?(?:ask|request|need|require)\b[^.\n]{0,40}$", re.I)
NEGATED_REQUEST = re.compile(r"\b(never|do\s+not|don['’]t)\s+(?:ever\s+)?$", re.I)


def _sentences(text: str) -> list[str]:
    return [s.strip() for s in SENT_SPLIT.split(text or "") if s.strip()]


def _cues_per_sentence(sentences: list[str]) -> dict[str, list[int]]:
    found: dict[str, list[int]] = {}
    for name, pattern in CUES.items():
        hits = []
        for i, sentence in enumerate(sentences):
            for match in pattern.finditer(sentence):
                if name == "credential" and NEGATED_REQUEST.search(sentence[:match.start()]):
                    continue
                if name in ("reward", "fee") and NEGATION.search(sentence[:match.start()]):
                    continue
                hits.append(i)
                break
        if hits:
            found[name] = sorted(set(hits))
    return found


def _near(a: int, b: int) -> bool:
    return abs(a - b) <= 1


def _official_sender(ctx: DetectionContext) -> bool | None:
    extra = ctx.extra or {}
    sender_domain = (extra.get("sender_domain") or "").lower()
    if not sender_domain:
        senders = (ctx.entities or {}).get("senders") or []
        if senders and "@" in senders[0]:
            sender_domain = senders[0].split("@")[-1].lower()
    if not sender_domain:
        return None
    reg = registrable_domain(sender_domain)
    return any(reg in official or any(reg.endswith("." + d) for d in official)
               for official in OFFICIAL_DOMAINS.values())


@register
class SemanticContextDetector(Detector):
    name = "semantic_context"
    version = "1.0.0"
    category = "semantic"
    content_types = ("text", "email", "document", "link")
    description = "Context-aware analysis of urgency, impersonation, payment, credential and deceptive language."

    def limitations(self) -> str:
        return ("Contextual pattern analysis of the text. It shows a combination of cues, "
                "not proof of intent. Sarcasm, translation and unusual wording can be missed.")

    def detect(self, ctx: DetectionContext) -> list[Finding]:
        text = ctx.text or ""
        if not text.strip():
            return []
        sentences = _sentences(text)
        cues = _cues_per_sentence(sentences)
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()

        def add(ftype, explanation, sentence, *, severity, category, confidence="medium",
                weight=1.0, dimension="security", entities=None):
            evidence = sentence[:400]
            key = (ftype, evidence[:100].lower())
            if key in seen:
                return
            seen.add(key)
            findings.append(make_finding(
                ftype, explanation, dimension=dimension, severity=severity,
                evidence=evidence, category=category, source="detection.semantic_context",
                confidence=confidence, weight=weight, detector=self.name,
                detector_version=self.version, finding_type=category,
                entities=entities or [], limitations=self.limitations(),
            ))

        # 1. Urgency only counts when it combines with another cue nearby.
        pressure_cues = {"threat", "credential", "verification", "payment", "secrecy", "impersonation",
                         "new_account", "reward"}
        for si in cues.get("urgency", []):
            combined = sorted({name for name in pressure_cues
                               if any(_near(si, j) for j in cues.get(name, []))})
            if not combined:
                continue  # legitimate urgent communication without other pressure
            sentence = " ".join(sentences[max(0, si - 1):min(len(sentences), si + 2)])
            severity = "High" if {"threat", "credential"} & set(combined) else "Moderate"
            add("Urgency combined with pressure cues",
                "Urgency alone is common in real notices. Here the urgent wording appears together with "
                f"{', '.join(combined)}. That combination is what scammers use to stop you from checking. "
                "Slow down and confirm it through an official channel.",
                sentence, severity=severity, category="language", weight=1.1,
                dimension="trustworthiness")

        # 2. Credential requests, judged in context (negated advice is ignored by the cue finder).
        for si in cues.get("credential", []):
            extra_cues = sorted({name for name in ("urgency", "threat", "secrecy", "impersonation")
                                 if any(_near(si, j) for j in cues.get(name, []))})
            severity = "High"
            weight = 1.25 if extra_cues else 1.0
            context_note = (
                f" It is also paired with {', '.join(extra_cues)}." if extra_cues else ""
            )
            add("Credential request in context",
                "You are asked to send or confirm a secret or financial detail. Real services do not ask "
                f"for passwords, OTP codes or full bank details through a message.{context_note}",
                sentences[si], severity=severity, category="credential", confidence="high", weight=weight)

        # 3. Payment requests are suspicious when combined with secrecy, new account or pressure.
        for si in cues.get("payment", []):
            others = sorted({name for name in ("secrecy", "new_account", "threat", "urgency",
                                               "impersonation", "reward")
                             if any(_near(si, j) for j in cues.get(name, []))})
            if not others:
                continue  # a plain invoice or payment line is not enough
            strong = "new_account" in others or "secrecy" in others
            add("Unusual payment request in context",
                "A payment is requested together with "
                f"{', '.join(others)}. Confirm the amount and the account with the organisation by phone "
                "using a number you already trust, not a number from this message.",
                sentences[si], severity="High" if strong else "Moderate", category="payment",
                confidence="high" if strong else "medium", weight=1.2 if strong else 1.0)

        # 4. Potential impersonation: a trusted name plus a request, with identity gaps.
        official_sender = _official_sender(ctx)
        has_generic_greeting = "generic_greeting" in cues
        has_request = "credential" in cues or "payment" in cues or "threat" in cues or "verification" in cues
        for si in cues.get("impersonation", []):
            if not has_request:
                continue
            nearby_request = any(
                _near(si, j) for name in ("credential", "payment", "threat", "urgency", "verification")
                for j in cues.get(name, [])
            )
            if not nearby_request:
                continue
            gap = has_generic_greeting or official_sender is False
            if official_sender is True and not has_generic_greeting:
                continue  # sender domain is the real brand; request may still be normal
            severity = "High" if official_sender is False else "Moderate"
            reason = ("the sender domain is not an official domain for this name" if official_sender is False
                      else "the message uses a generic greeting and cannot show who really sent it")
            add("Potential impersonation",
                "The message uses a trusted organisation or authority name and also makes a request, but "
                f"{reason}. Check the request on the organisation's official website or app.",
                sentences[si], severity=severity, category="impersonation",
                confidence="medium" if official_sender is None else "high",
                weight=1.1, dimension="trustworthiness")

        # 5. Inconsistent claims inside the same text.
        fee_claim_and_request = (
            any(re.search(r"\b(no\s+(?:registration|application|processing)?\s*fee|free\s+of\s+cost|"
                          r"no\s+charge|without\s+any\s+fee)\b", s, re.I) for s in sentences)
            and "fee" in cues
        )
        if fee_claim_and_request:
            sentence = next(s for s in sentences
                            if re.search(r"\b(no\s+(?:registration|application|processing)?\s*fee|"
                                         r"free\s+of\s+cost|no\s+charge|without\s+any\s+fee)\b", s, re.I))
            add("Conflicting fee claims",
                "The text says there is no fee, but another part asks for a payment. One of the two "
                "claims must be wrong. Ask the organiser to explain in writing.",
                sentence, severity="Moderate", category="inconsistency",
                confidence="medium", weight=1.1, dimension="trustworthiness")

        advice_about_secrets = re.search(
            r"\b(never|do\s+not|don['’]t)\s+(?:share|give|send|tell\s+anyone)\b[^.\n]{0,30}\b(password|otp|pin|cvv)\b",
            text, re.I)
        if advice_about_secrets and ("credential" in cues):
            add("Security advice contradicted by a request",
                "One part of the text says never to share a secret code, but another part asks for it. "
                "Treat the request as a trap.",
                sentences[cues["credential"][0]], severity="High", category="inconsistency",
                confidence="high", weight=1.2)

        # 6. Deceptive reward or promise wording together with a fee.
        if "reward" in cues and "fee" in cues:
            ei = cues["fee"][0]
            add("Deceptive reward pattern",
                "A prize, reward or guaranteed benefit is offered together with a payment or fee. "
                "Real prizes do not ask you to pay first. Do not send money or details.",
                sentences[ei], severity="High", category="language", confidence="high",
                weight=1.2, dimension="trustworthiness")

        return findings
