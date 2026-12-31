"""Offline: a saved imitation of a form page is used instead of the internet."""
from fastapi.testclient import TestClient

import main
from verification import page_check, router

PAGE = """<title>WINTER INTERNSHIP | IIT-BOMBAY Certified Program</title>
<div>SUGGEST 3 to 5 FRIENDS (NAME &amp; CONTACT NUMBER)</div><div>REFERRAL CODE</div>
<div>This form was created inside of WISDOM BHARAT PRIVATE LIMITED.</div>"""


def test_report_survives_quota_failure(monkeypatch):
    monkeypatch.setattr(router, "settings", lambda: ("", "m"))  # Gemini unavailable
    monkeypatch.setattr(page_check, "fetch", lambda _: PAGE)
    from conftest import authed_client
    response = authed_client(main.app).post("/api/v1/verify", json={"text": "Register https://forms.gle/abc"})
    detail = response.json()["detail"]
    assert response.status_code == 503
    assert detail["page_report"]["verdict"].startswith("Very likely misleading")
    assert detail["final_score"] == 65


def test_other_hosts_are_never_opened(monkeypatch):
    monkeypatch.setattr(page_check, "fetch", lambda _: 1 / 0)
    assert page_check.check_page("https://127.0.0.1/x http://forms.gle.evil.com/a") is None


def test_company_name_inside_tags(monkeypatch):
    page = PAGE.replace("inside of WISDOM BHARAT PRIVATE LIMITED.", "inside of <span>WISDOM BHARAT PRIVATE LIMITED</span>.")
    monkeypatch.setattr(page_check, "fetch", lambda _: page)
    report = page_check.check_page("https://forms.gle/abc")
    assert any("WISDOM BHARAT PRIVATE LIMITED" in line for line in report["found"])


def test_warns_strongly_without_company_name(monkeypatch):
    monkeypatch.setattr(page_check, "fetch", lambda _: PAGE.split("<div>This form")[0])
    assert page_check.check_page("https://forms.gle/abc")["score"] == 65
