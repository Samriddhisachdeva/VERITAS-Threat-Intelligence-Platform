"""Offline tests with a fake Gemini. They do not prove the real service works."""
import io
from types import SimpleNamespace as NS

from fastapi.testclient import TestClient
from PIL import Image

import main
from verification import extra

from conftest import authed_client
client = authed_client(main.app)
ANSWER = """IMAGE: Cannot tell
TEXT: Share your OTP now
VERDICT: Likely scam
SUMMARY: Do not reply.
CLAIM: Offer
STATUS: Could Not Verify
EXPLANATION: Nothing found."""


def fake(monkeypatch, sources=True, status="SUCCESS"):
    chunks = [NS(web=NS(title="a", uri="https://a.example"))] if sources else []
    candidate = NS(grounding_metadata=NS(grounding_chunks=chunks, grounding_supports=[], search_entry_point=None),
                   url_context_metadata=NS(url_metadata=[NS(url_retrieval_status=status)]))
    monkeypatch.setattr(extra, "gemini", lambda *_: NS(text=ANSWER, candidates=[candidate]))
    monkeypatch.setattr(extra, "domain_age_days", lambda _: 10)


def test_link(monkeypatch):
    fake(monkeypatch)
    body = client.post("/api/v1/verify/link", json={"url": "example.com"}).json()
    assert body["final_score"] == 75 and body["page_opened"] and body["domain_age_days"] == 10


def test_verdict_without_sources_does_not_raise_score(monkeypatch):
    fake(monkeypatch, sources=False, status="ERROR")
    body = client.post("/api/v1/verify/link", json={"url": "https://example.com"}).json()
    assert body["final_score"] < 25 and not body["online_verified"]


def test_bad_link():
    assert client.post("/api/v1/verify/link", json={"url": "not a link"}).status_code == 400


def test_image_words_are_scored(monkeypatch):
    fake(monkeypatch, sources=False)
    buffer = io.BytesIO()
    Image.new("RGB", (32, 32)).save(buffer, "PNG")
    body = client.post("/api/v1/verify/image", files={"file": ("a.png", buffer.getvalue())}).json()
    assert body["final_score"] >= 25
