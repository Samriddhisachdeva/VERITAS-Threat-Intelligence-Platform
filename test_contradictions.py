"""Cross-document contradiction detection tests."""
from fastapi.testclient import TestClient

import main
from intelligence_engine.contradictions import compare_items, extract_claims

from conftest import authed_client
client = authed_client(main.app)

INVOICE_A = """Invoice INV-1042
From: billing@acme-supplies.com
Acme Supplies Private Limited
Date: 12 December 2026
Total: ₹ 45,000
Pay to account: 123456789012
Approved by IIT Bombay
No registration fee is required.
"""

INVOICE_B = """Invoice INV-1042 copy
From: billing@acme-supplies.com
Acme Supplies Pvt Ltd
Date: 14 December 2026
Total: ₹ 85,000
Pay to account: 999888777666
Registration fee applies.
"""


def test_extraction_finds_fields():
    claims = extract_claims("a", INVOICE_A)
    assert any("acme" in c.normalized for c in claims.organizations)
    assert any("45000" in c.normalized for c in claims.amounts)
    assert any("2026-12-12" in c.normalized for c in claims.dates)
    assert any("123456789012" in c.normalized for c in claims.instructions)
    assert any("iit" in c.normalized for c in claims.affiliations)
    assert any(c.normalized.startswith("billing@") for c in claims.contacts)


def test_conflicting_invoices_return_evidence_and_locations():
    result = compare_items([
        {"id": "docA", "content_type": "document", "text": INVOICE_A},
        {"id": "docB", "content_type": "document", "text": INVOICE_B},
    ])
    types = {c["type"] for c in result["conflicts"]}
    assert "amount_conflict" in types
    assert "instruction_conflict" in types
    fee_conflict = next(c for c in result["conflicts"] if c["field"] == "instructions"
                        and c["severity"] == "High")
    assert fee_conflict["suspicious"] is True
    assert all(c["explanation"] for c in result["conflicts"])
    for c in result["conflicts"]:
        assert c["claims"][0]["location"] and c["claims"][1]["location"]
        assert len(c["claims"][0]["item_id"]) > 0
    assert result["summary"]["suspicious_conflicts"] >= 1


def test_ordinary_difference_is_low_severity_not_suspicious():
    a = "Invoice from Alpha Traders. Date: 2026-01-05. Total: ₹500."
    b = "Invoice from Beta Traders. Date: 2026-02-09. Total: ₹900."
    result = compare_items([
        {"id": "1", "content_type": "document", "text": a},
        {"id": "2", "content_type": "document", "text": b},
    ])
    assert result["conflicts"]
    assert all(not c["suspicious"] for c in result["conflicts"])
    assert all(c["severity"] in ("Low", "Moderate") for c in result["conflicts"])
    assert result["summary"]["suspicious_conflicts"] == 0


def test_lookalike_domain_and_contact_are_suspicious():
    a = "Contact us at support@paypal.com and visit https://paypal.com/login"
    b = "Contact us at support@paypa1.com and visit https://paypa1.com/login"
    result = compare_items([{"id": "a", "text": a}, {"id": "b", "text": b}])
    assert any(c["type"] == "domain_lookalike" and c["suspicious"] for c in result["conflicts"])


def test_same_sender_name_different_address_is_conflict():
    a = "From: HR Team <hr@realcompany.com>\nPlease send details."
    b = "From: HR Team <hr@realcompany-hr.top>\nPlease send details."
    result = compare_items([{"id": "a", "text": a}, {"id": "b", "text": b}])
    assert any(c["type"] == "sender_identity_conflict" for c in result["conflicts"])


def test_compare_endpoint():
    body = {"items": [
        {"id": "docA", "content_type": "document", "text": INVOICE_A},
        {"id": "docB", "content_type": "document", "text": INVOICE_B},
    ]}
    response = client.post("/api/v1/compare", json=body)
    assert response.status_code == 200
    assert response.json()["conflicts"]
    assert client.post("/api/v1/compare", json={"items": [{"id": "1", "text": "hi"}]}).status_code == 422
