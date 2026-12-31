"""Campaign correlation and explainable graph edges."""
from fastapi.testclient import TestClient

import main
from intelligence_engine.graph_builder import build_graph, find_correlations, to_json

from conftest import authed_client
client = authed_client(main.app)


def result(aid, *, domains=(), senders=(), summary="", findings=None, sender_name=None, risk=30):
    return {
        "analysis_id": aid, "content_type": "email", "risk_score": risk,
        "source": {"sender": senders[0] if senders else None, "sender_name": sender_name},
        "entities": {"domains": list(domains), "senders": list(senders), "emails": [], "phones": [],
                     "amounts": [], "attachments": [], "other": []},
        "findings": findings or [], "summary": summary,
    }


def test_exact_shared_entity_edges_are_confirmed_and_explained():
    a = result("A1", domains=["evil-pay.xyz"], senders=["x@evil-pay.xyz"],
               findings=[{"type": "Brand name does not match link domain", "category": "impersonation",
                          "explanation": "mentions 'PayPal' but domain is evil-pay.xyz", "evidence": "evil-pay.xyz"}])
    b = result("A2", domains=["evil-pay.xyz"], senders=["x@evil-pay.xyz"])
    graph = build_graph([a, b])
    data = to_json(graph)
    assert data["edges"]
    for edge in data["edges"]:
        assert edge["explanation"] and edge["relationship"] and edge["basis"]
    shared = [c for c in find_correlations(graph) if c["basis"] == "confirmed_shared_entity"]
    assert any(c["type"] == "shared_domain" and "exact" in c["explanation"].lower() for c in shared)


def test_inferred_similar_content_is_labelled_inferred():
    findings_a = [{"type": "Urgency plus threat", "category": "language",
                   "explanation": "Account will be suspended immediately and payment is required today",
                   "evidence": "account suspended payment today"}]
    findings_b = [{"type": "Urgency plus threat", "category": "language",
                   "explanation": "Account will be suspended immediately and payment is required today",
                   "evidence": "account suspended payment today"}]
    a = result("A1", domains=["one.example"], summary="Account suspended payment required today", findings=findings_a)
    b = result("A2", domains=["two.example"], summary="Account suspended payment required today", findings=findings_b)
    graph = build_graph([a, b])
    corr = find_correlations(graph)
    inferred = [c for c in corr if c["basis"] == "inferred_similarity"]
    assert inferred and all(c["explanation"] for c in inferred)
    edge = next(e for e in to_json(graph)["edges"] if e["basis"] == "inferred_similarity")
    assert edge["relationship"] == "similar_deceptive_content"


def test_common_public_domain_does_not_link_items():
    a = result("A1", domains=["gmail.com"])
    b = result("A2", domains=["gmail.com"])
    graph = build_graph([a, b])
    assert not find_correlations(graph)


def test_investigate_returns_explained_edges():
    a = client.post("/api/v1/analyse/text", json={
        "text": "Your account will be suspended immediately. Share your OTP at https://evil-pay.xyz/verify"}
    ).json()
    b = client.post("/api/v1/analyse/text", json={
        "text": "Final notice: verify your account at https://evil-pay.xyz/verify or it will be closed."}
    ).json()
    body = client.post("/api/v1/investigate", json={"analysis_results": [a, b]}).json()
    graph = body["intelligence"]["graph"]
    assert graph["edges"]
    for edge in graph["edges"]:
        assert edge.get("explanation")
        assert edge.get("basis") in ("confirmed_shared_entity", "inferred_similarity")
    corr = body["intelligence"]["correlations"]
    assert any(c["basis"] == "confirmed_shared_entity" for c in corr)
