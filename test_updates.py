import ratelimit
from Emails.phishing_detector import analyse_text
from fastapi.testclient import TestClient

SCAM = """Internship Opportunity! Earn a stipend of Rs 45,000 per month. No experience required, open to all years.
Government certification provided. Use IIT referral code IITB2026 while applying. Limited seats.
Apply now: https://forms.gle/abc123XYZ"""
LEGIT = """Summer Internship 2027 at Acme Analytics. 8 weeks, stipend Rs 15,000 per month. Applicants should know Python.
Apply on https://www.acme-analytics.com/careers by 15 March. Shortlisted students will be interviewed. No fee is charged."""
BORDER = "Our college club has a volunteer internship, open to all years. Register using https://forms.gle/club2027"


def test_combined_offer_signals_raise_the_score_and_quote_the_text():
    result = analyse_text(SCAM)
    assert result.risk_score >= 50
    assert sum(f.evidence in SCAM for f in result.findings) >= 5


def test_genuine_and_borderline_notices_are_not_high_risk():
    assert analyse_text(LEGIT).risk_score < 25
    assert analyse_text(BORDER).risk_score < 50


def test_login_attempts_are_limited(monkeypatch):
    from main import app
    monkeypatch.setenv("VERITAS_RATE_LIMIT", "1")
    ratelimit.reset()
    client = TestClient(app)
    codes = [client.post("/api/v1/auth/login", json={"email": "no@example.test", "password": "wrong-password"}).status_code
             for _ in range(11)]
    assert codes[-1] == 429 and 429 not in codes[:10]
    ratelimit.reset()


def test_quota_on_search_falls_back_to_a_labelled_unchecked_reading(monkeypatch):
    from verification import router

    class Models:
        def generate_content(self, **kwargs):
            if kwargs.get("config"):
                raise router.GeminiError("quota_exceeded")
            return type("Reply", (), {"text": "This asks for a fee. Check with the organiser."})()

    monkeypatch.setattr(router, "settings", lambda: ("key", "model"))
    monkeypatch.setattr(router, "make_client", lambda key: type("Client", (), {"models": Models()})())
    monkeypatch.setattr(router, "_search_blocked_until", 0.0)
    report = router.ask_gemini("Pay the registration fee today")
    assert report["grounded"] is False and report["sources"] == [] and report["verdict"] == "Could not verify"
