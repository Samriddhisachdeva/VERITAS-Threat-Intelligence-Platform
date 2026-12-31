"""Turn risky connections into one incident with next steps."""
from Risk.severity import level_for_score


def build_incident(results: list[dict], correlations: list[dict]) -> dict | None:
    risky = [c for c in correlations if c["severity"] != "Low"]
    if not risky:
        return None
    ids = {i for c in risky for i in c["related_ids"]}
    worst = max(r.get("risk_score", 0) for r in results if r["analysis_id"] in ids)
    score = min(100, worst + 10 * (len(ids) - 1))  # +10 for each extra linked item
    domains = ", ".join(c["evidence"] for c in risky)
    actions = [f"Do not open links on {domains}.",
               "Verify the sender through a channel you already trust.",
               "Report the linked messages to your IT or security team."]
    return {"incident_id": "INC-" + min(ids), "title": f"Linked suspicious activity on {domains}",
            "risk_score": score, "risk_level": level_for_score(score), "related_ids": sorted(ids),
            "steps": [{"order": n, "action": a, "priority": "High"} for n, a in enumerate(actions, 1)]}
