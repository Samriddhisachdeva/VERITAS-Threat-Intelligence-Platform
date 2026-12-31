from verification.router import build_report


def test_reply_without_claims_is_kept_but_cannot_raise_the_score():
    report = build_report("VERDICT: Likely scam\nSUMMARY: Do not reply. Check with your bank.", [], [])
    assert report["claims"] == []
    assert report["verdict"] == "Could not verify"
