"""Evaluation on synthetic labelled examples.

These cases are not tied to a single hardcoded string: each class contains
several phrasings, including cases that use none of the exact phrases from
the rule files. The test measures detection coverage and error rates on the
offline detector pipeline (no network, no LLM).
"""
from Emails.phishing_detector import analyse_text

# label: "suspicious" means the item should be flagged (suspicious or high risk);
# "legit" means it should not be flagged; "ambiguous" means it must not be high risk.
DATASET = [
    # Legitimate communications, including urgent and payment-related ones.
    ("legit", "Your electricity bill for November is attached. Payment is due on 20 December 2026."),
    ("legit", "Reminder: your passport appointment is tomorrow at 10 am. Please arrive 15 minutes early."),
    ("legit", "Team lunch is at 1 pm today in the cafeteria. Reply if you are joining."),
    ("legit", "Your order #8821 has shipped. Track it on the official site with your account."),
    ("legit", "Security notice: we will never ask for your OTP or password. Keep it private."),
    ("legit", "Please review the attached project plan before our meeting on Friday."),
    ("legit", "Your library book is due tomorrow. Renew it at the front desk if you need more time."),
    # Suspicious communications with different wording.
    ("suspicious", "Urgent: your account will be suspended today. Share your OTP to verify your account."),
    ("suspicious", "Dear customer, your bank account is blocked. Send your card number and CVV immediately."),
    ("suspicious", "We changed our bank details. Transfer the funds to the new account before 5 pm."),
    ("suspicious", "Congratulations, you have won a prize. Pay the processing fee to claim your reward."),
    ("suspicious", "Final notice: failure to pay the penalty will lead to legal action within 24 hours."),
    ("suspicious", "Connect your wallet and enter your seed phrase to validate your wallet."),
    ("suspicious", "Update your payment details at http://paypal-secure-login.xyz/account now."),
    # Ambiguous: something worth checking, but not enough for a high-risk result.
    ("ambiguous", "A new internship is announced. Register at https://forms.gle/xyz for details."),
    ("ambiguous", "Your parcel is waiting. Check the delivery status on the courier website."),
    ("ambiguous", "Please verify your email address to continue using the newsletter."),
]


def _flagged(result) -> bool:
    verdict = result.assessment.verdict if result.assessment else ""
    return verdict in ("suspicious", "high_risk") or result.risk_score >= 25


def test_detection_coverage_and_error_rates():
    counts = {"legit": 0, "suspicious": 0, "ambiguous": 0}
    flagged = {"legit": 0, "suspicious": 0, "ambiguous": 0}
    high_ambiguous = 0
    for label, text in DATASET:
        counts[label] += 1
        result = analyse_text(text)
        if _flagged(result):
            flagged[label] += 1
        if label == "ambiguous" and result.assessment and result.assessment.verdict == "high_risk":
            high_ambiguous += 1

    suspicious_recall = flagged["suspicious"] / counts["suspicious"]
    legit_false_positive_rate = flagged["legit"] / counts["legit"]

    assert suspicious_recall >= 0.85, f"suspicious recall too low: {suspicious_recall:.2f}"
    assert legit_false_positive_rate <= 0.15, f"legit false-positive rate too high: {legit_false_positive_rate:.2f}"
    assert high_ambiguous == 0, "ambiguous cases must not be rated high risk"


def test_assessment_is_not_based_on_keyword_alone():
    # A legitimate sentence that contains a 'risky' keyword but no risky context.
    benign = analyse_text("Never share your PIN or OTP. Our bank will never ask for it.")
    assert not any(f.category == "credential" for f in benign.findings)

    # A suspicious message that avoids the classic keywords.
    unseen = analyse_text(
        "Your locker access ends tonight. To keep it active, send us the six digit number we texted you.")
    assert _flagged(unseen)
