"""Offline tests: Gemini is replaced by a fake. They do NOT prove that your key or network works."""
import socket
from types import SimpleNamespace as NS

import pytest
from fastapi.testclient import TestClient
from google.genai import errors

import main
from verification import gemini_client, router

from conftest import authed_client
client = authed_client(main.app)
TEXT = "Government Certifications. Register: https://forms.gle/abc R-Code: IIT"
ANSWER = """ORGANISATION: None stated
VERDICT: Suspicious
SUMMARY: The organiser is not named. Ask who runs it.
CLAIM: Government certification
STATUS: Contradicted
EXPLANATION: No link to a source here.
CLAIM: Google Forms registration
STATUS: Confirmed
EXPLANATION: The link is a Google Forms short link."""


def post(text=TEXT):
    return client.post("/api/v1/verify", json={"text": text})


def fake(monkeypatch, answer=ANSWER, error=None, sources=True):
    chunks = [NS(web=NS(title="example.org", uri="https://example.org/a"))] if sources else []
    supports = [NS(segment=NS(text="The link is a Google Forms short link."), grounding_chunk_indices=[0])]
    meta = NS(grounding_chunks=chunks, grounding_supports=supports, search_entry_point=None)

    def generate(**_):
        if error:
            raise error
        return NS(text=answer, candidates=[NS(grounding_metadata=meta)])

    monkeypatch.setattr(router, "settings", lambda: ("fake-key", "fake-model"))
    monkeypatch.setattr(router, "make_client", lambda _: NS(models=NS(generate_content=generate)))


def test_report_only_accepts_sourced_judgements(monkeypatch):
    fake(monkeypatch)
    body = post().json()
    assert [c["status"] for c in body["claims"]] == ["Could Not Verify", "Confirmed"]
    assert body["claims"][1]["sources"][0]["url"] == "https://example.org/a"
    assert body["urls"] == ["https://forms.gle/abc"]


def test_no_sources_means_could_not_verify(monkeypatch):
    fake(monkeypatch, sources=False)
    body = post().json()
    assert body["verdict"] == "Could not verify" and not body["online_verified"]
    assert {c["status"] for c in body["claims"]} == {"Could Not Verify"}


@pytest.mark.parametrize("text,status", [("", 422), ("   ", 400), ("a" * 5001, 422)])
def test_bad_input(text, status):
    assert post(text).status_code == status


def test_missing_key(monkeypatch):
    monkeypatch.setattr(router, "settings", lambda: ("", "m"))
    response = post()
    assert response.status_code == 503
    assert response.json()["detail"]["error"] == "missing_api_key"
    assert "risk_score" in response.json()["detail"]["local_analysis"]


def api_error(code, message="x"):
    return errors.APIError(code, {"error": {"code": code, "message": message, "status": "X"}})


def dns_error():
    error = ConnectionError("connect failed")
    error.__cause__ = socket.gaierror(11001, "getaddrinfo failed")
    return error


@pytest.mark.parametrize("error,category", [
    (api_error(401), "invalid_api_key"), (api_error(400, "API key not valid."), "invalid_api_key"),
    (api_error(403), "permission_denied"), (api_error(404), "model_unavailable"),
    (api_error(429), "quota_exceeded"), (api_error(500), "unexpected_error"),
    (dns_error(), "network_dns"), (TimeoutError(), "network_timeout"),
])
def test_external_failures(monkeypatch, error, category):
    fake(monkeypatch, error=error)
    response = post()
    assert response.status_code == 503 and response.json()["detail"]["error"] == category


def test_malformed_answer(monkeypatch):
    fake(monkeypatch, answer="Sorry, something else")
    assert post().json()["detail"]["error"] == "bad_response"


def test_document_online_check(monkeypatch):
    import io

    import docx

    fake(monkeypatch)
    buffer, document = io.BytesIO(), docx.Document()
    document.add_paragraph(TEXT)
    document.save(buffer)
    response = client.post("/api/v1/verify/document", files={"file": ("a.docx", buffer.getvalue())})
    assert response.status_code == 200 and response.json()["claims"]
