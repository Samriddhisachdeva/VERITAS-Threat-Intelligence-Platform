"""Tests for the multi-engine detection architecture, contextual analysis and explainable scoring."""
import io
import json
from types import SimpleNamespace as NS

from PIL import Image

from detection.base import DetectionContext, Detector
from detection.pipeline import run_pipeline
from detection.registry import _DETECTORS, detector_catalog, register
from Risk.explainable import assess
from Risk.scoring import make_finding
from Emails.phishing_detector import analyse_email, analyse_text


def test_detectors_are_discovered_from_files():
    names = {d["name"] for d in detector_catalog()}
    assert {"structural", "semantic_context", "identity_consistency",
            "config_rules", "external_reputation", "provenance", "llm_semantic"} <= names


def test_new_detector_can_be_added_without_touching_app():
    @register
    class TempDetector(Detector):
        name = "temp_test_detector"
        version = "9.9.9"
        category = "test"
        content_types = ("text",)

        def detect(self, ctx):
            if "xyzzy-test-token" not in ctx.text:
                return []
            return [make_finding(
                "Temporary test finding", "This came from a newly registered detector.",
                dimension="security", severity="Moderate", evidence="xyzzy-test-token",
                category="language", source=self.name, confidence="high", weight=1.0,
                detector=self.name, detector_version=self.version,
                finding_type="temp_check", entities=["token"], limitations="Test only.",
            )]

    try:
        result = run_pipeline(DetectionContext(content_type="text", text="hello xyzzy-test-token"))
        found = [f for f in result.findings if f.detector == "temp_test_detector"]
        assert len(found) == 1
        f = found[0]
        assert (f.detector, f.detector_version, f.finding_type, f.severity) == (
            "temp_test_detector", "9.9.9", "temp_check", "Moderate")
        assert f.evidence and f.explanation and f.confidence and f.entities and f.limitations
        check = next(c for c in result.checks if c.detector == "temp_test_detector")
        assert check.status == "ran" and check.finding_count == 1
    finally:
        _DETECTORS.pop("temp_test_detector", None)


def _semantic(text):
    return [f for f in run_pipeline(DetectionContext(content_type="text", text=text)).findings
            if f.detector == "semantic_context"]


def test_legitimate_urgent_message_is_not_flagged():
    text = "Reminder: your passport appointment is tomorrow at 10 am. Please arrive 15 minutes early."
    assert _semantic(text) == []


def test_urgency_alone_is_not_proof():
    assert _semantic("Please reply urgently about the meeting agenda.") == []


def test_urgency_plus_threat_is_flagged_with_context():
    text = "Your account will be suspended immediately. Confirm now or lose access."
    findings = _semantic(text)
    assert any("Urgency" in f.type or "urgency" in f.type.lower() or f.category in ("language", "impersonation")
               for f in findings)
    assert all(f.explanation for f in findings)


def test_credential_request_negated_advice_not_flagged():
    assert not any(f.category == "credential" for f in _semantic(
        "Security tip: never share your OTP or password with anyone."))


def test_credential_request_flagged():
    findings = _semantic("Please share your OTP immediately to keep your account active.")
    assert any(f.category == "credential" and f.severity == "High" for f in findings)


def test_impersonation_needs_identity_gap():
    ctx = DetectionContext(content_type="email", text="Dear customer, HDFC bank security needs you to verify your account urgently.",
                           extra={"sender_domain": "secure-hdfc-verify.xyz"})
    findings = [f for f in run_pipeline(ctx).findings if f.detector == "semantic_context"]
    assert any(f.category == "impersonation" for f in findings)
    assert all("immediately" not in f.evidence.lower() or len(f.evidence) > 5 for f in findings)


def test_conflicting_fee_claim():
    findings = _semantic("This internship is free of cost. Pay the registration fee to confirm your seat.")
    assert any(f.category == "inconsistency" for f in findings)


def test_configurable_rules_from_file(tmp_path, monkeypatch):
    rules = {"version": "test", "rules": [
        {"id": "T-1", "version": "2.1", "name": "Test indicator", "type_label": "Test rule fired",
         "description": "A rule from config.", "category": "language", "dimension": "trustworthiness",
         "severity": "Moderate", "pattern": "qwerty-indicator", "confidence": "medium",
         "applies_to": ["text"], "enabled": True, "expires_at": None, "trusted_exceptions": []},
        {"id": "T-2", "version": "1.0", "name": "Disabled", "pattern": "qwerty-indicator",
         "enabled": False, "applies_to": ["text"]},
        {"id": "T-3", "version": "1.0", "name": "Expired", "pattern": "qwerty-indicator",
         "enabled": True, "expires_at": "2020-01-01T00:00:00Z", "applies_to": ["text"]},
        {"id": "T-4", "version": "1.0", "name": "Exception rule", "pattern": "excused-token",
         "enabled": True, "applies_to": ["text"], "trusted_exceptions": ["verified in person"]},
    ]}
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(rules), encoding="utf-8")
    monkeypatch.setenv("VERITAS_RULES_FILE", str(path))

    result = run_pipeline(DetectionContext(content_type="text", text="This has qwerty-indicator inside."))
    hits = [f for f in result.findings if f.detector == "config_rules"]
    assert len(hits) == 1 and hits[0].entities == ["T-1"] and hits[0].detector_version == "2.1"

    # Trusted exception suppresses the rule.
    excused = run_pipeline(DetectionContext(content_type="text", text="Verified in person. excused-token"))
    assert not [f for f in excused.findings if f.detector == "config_rules"]


def test_llm_engine_validates_structured_output_and_never_sets_verdict(monkeypatch):
    payload = {
        "insufficient_context": False,
        "summary_for_user": "You received a message that looks unusual.",
        "findings": [{
            "title": "AI noticed a payment change", "category": "payment", "severity": "Moderate",
            "evidence": "pay this now", "explanation": "You are asked to pay in a hurry.",
            "confidence": "medium", "entities": ["payment"], "limitation": "AI reading.",
        }],
    }

    class FakeModels:
        def generate_content(self, **kwargs):
            return NS(text=json.dumps(payload))

    class FakeClient:
        models = FakeModels()

    monkeypatch.setattr("verification.gemini_client.settings", lambda: ("k", "m"))
    monkeypatch.setattr("verification.gemini_client.make_client", lambda _: FakeClient())
    ctx = DetectionContext(content_type="text", text="Pay this now to avoid closure.", use_llm=True)
    result = run_pipeline(ctx)
    llm = [f for f in result.findings if f.detector == "llm_semantic"]
    assert len(llm) == 1 and llm[0].severity == "Moderate"
    assert "verdict" not in llm[0].model_dump()

    class BadModels:
        def generate_content(self, **kwargs):
            return NS(text="not json at all")

    FakeClient.models = BadModels()
    bad = run_pipeline(DetectionContext(content_type="text", text="Pay this now.", use_llm=True))
    assert not [f for f in bad.findings if f.detector == "llm_semantic"]
    check = next(c for c in bad.checks if c.detector == "llm_semantic")
    assert check.status == "unavailable"


def test_explainable_assessment_verdicts():
    low = assess([], "text", evidence_available={"authenticity": True, "security": True, "trustworthiness": True})
    assert low.verdict == "low_observed_risk" and low.calibrated is False

    high = assess([make_finding("x", "y", severity="High", confidence="high"),
                   make_finding("a", "b", severity="Moderate", confidence="high", source="b")],
                  "text", evidence_available={"authenticity": True, "security": True, "trustworthiness": True})
    assert high.verdict == "high_risk" and high.threat_severity > 50

    suspicious = assess([make_finding("x", "y", severity="Moderate")], "text",
                        evidence_available={"authenticity": True, "security": True, "trustworthiness": True})
    assert suspicious.verdict == "suspicious"

    # Inconclusive when a relevant check did not complete and evidence is weak.
    from Risk.explainable import DetectorCheck
    checks = [
        DetectorCheck(detector="a", status="ran"),
        DetectorCheck(detector="b", status="ran"),
        DetectorCheck(detector="c", status="unavailable"),
        DetectorCheck(detector="d", status="unavailable"),
    ]
    inconclusive = assess([], "text", detector_checks=checks)
    assert inconclusive.verdict in ("inconclusive", "insufficient_evidence")

    mostly_missing = [DetectorCheck(detector="a", status="ran"),
                      DetectorCheck(detector="b", status="unavailable"),
                      DetectorCheck(detector="c", status="error")]
    assert assess([], "text", detector_checks=mostly_missing).verdict == "insufficient_evidence"


def test_failed_detector_reduces_coverage_to_insufficient_evidence():
    ctx = DetectionContext(content_type="text", text="Hello, this is a normal note.")
    result = run_pipeline(ctx, exclude={"config_rules", "identity_consistency", "structural"})
    from Risk.explainable import assess as run_assess
    assessment = run_assess([], "text", detector_checks=result.checks)
    assert assessment.coverage < 0.5
    assert assessment.verdict == "insufficient_evidence"


def test_app_response_contains_checks_and_assessment():
    response = analyse_text("Your bank account will be suspended immediately. Share your OTP now.")
    assert response.assessment is not None
    assert response.detector_checks
    assert response.findings and all(f.detector for f in response.findings)
    assert response.assessment.verdict in ("suspicious", "high_risk")
    assert response.summary.startswith("We found") or response.summary.startswith("We checked")


def test_missing_image_metadata_is_not_a_finding():
    from Images.image_analyser import analyse_image

    buffer = io.BytesIO()
    Image.new("RGB", (32, 32)).save(buffer, "PNG")
    response = analyse_image("photo.png", buffer.getvalue())
    # No provenance finding is fabricated only because metadata is absent.
    assert not any(f.detector == "provenance" for f in response.findings)
    prov_check = next((c for c in response.detector_checks if c.detector == "provenance"), None)
    assert prov_check is None or "missing evidence" in prov_check.limitations.lower() or prov_check.status == "ran"


def test_email_auth_failure_is_evidence():
    raw = ("From: Bank <alerts@example-bank.com>\n"
           "Subject: Notice\n"
           "Authentication-Results: mx.example; spf=fail; dkim=fail\n\n"
           "Your account will be suspended. Verify your account now.")
    response = analyse_email(raw)
    types = {f.type for f in response.findings}
    assert any("SPF" in t for t in types)
    # The provenance and identity engines both ran for the email.
    statuses = {c.detector: c.status for c in response.detector_checks}
    assert statuses.get("provenance") in ("ran", "no_findings")
    assert statuses.get("identity_consistency") in ("ran", "no_findings")
