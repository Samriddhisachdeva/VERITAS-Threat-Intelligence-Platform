"""Local rules and API behaviour. No Gemini calls."""
import io

import docx
from fastapi.testclient import TestClient
from PIL import Image

import main

from conftest import authed_client
client = authed_client(main.app)
OFFER = """- Government Certifications + LOR
- Remote Internship
- Scholarships up to ₹10,000
- No Prior Experience Required
Register Now: https://forms.gle/abc"""


def text(value):
    return client.post("/api/v1/analyse/text", json={"text": value}).json()


def upload(path, name, data):
    return client.post(f"/api/v1/{path}", files={"file": (name, data)})


def word(value):
    buffer, document = io.BytesIO(), docx.Document()
    document.add_paragraph(value)
    document.save(buffer)
    return buffer.getvalue()


def test_offer_is_moderate_not_fraud():
    assert text(OFFER)["risk_level"] == "Moderate"


def test_form_link_alone_is_not_flagged():
    assert text("Lunch poll: https://forms.gle/abc")["risk_score"] == 0


def test_document_catches_password_request():
    body = upload("analyse/document", "a.docx", word("Verify your password immediately")).json()
    assert body["risk_score"] >= 25


def test_image_and_bad_uploads():
    buffer = io.BytesIO()
    Image.new("RGB", (64, 64)).save(buffer, "PNG")
    assert upload("analyse/image", "a.png", buffer.getvalue()).status_code == 200
    bad = upload("analyse/image", "a.png", b"nope")
    assert bad.status_code == 400 and "0x" not in bad.text
    assert upload("analyse/document", "a.txt", b"x").status_code == 400
    assert upload("verify/document", "a.txt", b"x").status_code == 400


def test_errors_have_one_shape():
    body = client.post("/api/v1/analyse/text", json={}).json()
    assert body["detail"]["error"] == "invalid_request"


def test_odd_input_does_not_crash():
    assert client.post("/api/v1/analyse/text", json={"text": "http://a.com:99999/x"}).status_code == 200
    bad = {"analysis_results": [{"analysis_id": "1", "entities": "wrong"}]}
    assert client.post("/api/v1/investigate", json=bad).status_code == 400
    other = client.post("/api/v1/investigate", json={"urls": ["bit.ly/x"]})
    assert other.json()["intelligence"]["urls"][0]["risk_score"] > 0
