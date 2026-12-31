"""Incident workflow and analyst feedback tests."""
from fastapi.testclient import TestClient

import main
from intelligence_engine import investigation

from conftest import authed_client
client = authed_client(main.app)


def setup_module(_):
    pass


def test_incident_workflow(monkeypatch, tmp_path):
    monkeypatch.setattr(investigation, "DATA_FILE", tmp_path / "incidents.json")
    created = client.post("/api/v1/incidents", json={
        "title": "Invoice fraud campaign", "analysis_ids": ["A-1", "A-2"],
        "correlations": [{"id": "C1", "type": "shared_domain", "basis": "confirmed_shared_entity"}],
    })
    assert created.status_code == 200
    inc = created.json()
    iid = inc["incident_id"]
    assert inc["status"] == "open" and inc["feedback_applied_to_models"] is False

    # Add an investigation note.
    noted = client.post(f"/api/v1/incidents/{iid}/notes", json={"text": "Checked the domain registration."}).json()
    assert noted["notes"][0]["text"] == "Checked the domain registration."

    # Status change.
    patched = client.patch(f"/api/v1/incidents/{iid}", json={"status": "in_review"}).json()
    assert patched["status"] == "in_review"

    # Confirm one finding, mark another false positive, one inconclusive.
    for fid, outcome in (("F1", "confirmed"), ("F2", "false_positive"), ("F3", "inconclusive")):
        body = client.post(f"/api/v1/incidents/{iid}/feedback",
                           json={"finding_id": fid, "outcome": outcome, "note": "analyst note"}).json()
        assert body["feedback_applied_to_models"] is False
        assert "not changed automatically" in body["note"] or "No detector" in body["note"]
    current = client.get(f"/api/v1/incidents/{iid}").json()
    assert {d["outcome"] for d in current["findings_review"]} == {"confirmed", "false_positive", "inconclusive"}
    # Feedback did not change any model or rule file.
    assert current["feedback_applied_to_models"] is False

    # Simulated escalation only.
    escalated = client.post(f"/api/v1/incidents/{iid}/escalate").json()
    assert escalated["status"] == "escalated"
    assert escalated["escalation"]["simulated"] is True
    assert "No external system" in escalated["escalation"]["message"]

    listed = client.get("/api/v1/incidents").json()
    assert any(i["incident_id"] == iid for i in listed["incidents"])
    assert client.get("/api/v1/incidents/INC-NOPE").status_code == 404

    # A different authenticated account cannot discover or mutate this incident.
    from conftest import authed_client
    import main
    other = authed_client(main.app)
    assert other.get("/api/v1/incidents").json()["incidents"] == []
    assert other.get(f"/api/v1/incidents/{iid}").status_code == 404
    assert other.patch(f"/api/v1/incidents/{iid}", json={"title": "stolen"}).status_code == 404
    assert other.post(f"/api/v1/incidents/{iid}/notes", json={"text": "no"}).status_code == 404
    assert other.post(f"/api/v1/incidents/{iid}/feedback", json={
        "finding_id": "F1", "outcome": "confirmed"}).status_code == 404
    assert other.post(f"/api/v1/incidents/{iid}/escalate").status_code == 404

    # Legacy records without owner_id are hidden, not assigned to the first user.
    legacy_id = "INC-LEGACY1"
    import json
    path = tmp_path / "incidents.json"
    data = json.loads(path.read_text())
    data[legacy_id] = {"incident_id": legacy_id, "title": "Old ownerless incident"}
    path.write_text(json.dumps(data))
    assert all(i["incident_id"] != legacy_id for i in client.get("/api/v1/incidents").json()["incidents"])
    assert client.get(f"/api/v1/incidents/{legacy_id}").status_code == 404
