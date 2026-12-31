"""The Part 2 API route."""
from auth import current
from fastapi import APIRouter, Depends, HTTPException

from intelligence_engine.graph_builder import build_graph, find_correlations, to_json
from intelligence_engine.incident import build_incident
from intelligence_engine.models import InvestigateRequest
from intelligence_engine.url_intel import check_urls

router = APIRouter(prefix="/api/v1", tags=["intelligence"], dependencies=[Depends(current)])


@router.post("/investigate")
def investigate(body: InvestigateRequest) -> dict:
    try:
        return _investigate(body)
    except (AttributeError, KeyError, TypeError, ValueError):
        raise HTTPException(400, {"error": "bad_result", "message": "An analysis result has the wrong shape."}) from None


def _investigate(body: InvestigateRequest) -> dict:
    results = list(body.analysis_results)
    if body.analysis_result:
        results.append(body.analysis_result)

    if not (results or body.urls or body.domains):
        raise HTTPException(400, {"error": "empty_input", "message": "Nothing to investigate."})
    if any("analysis_id" not in r for r in results):
        raise HTTPException(400, {"error": "bad_result", "message": "Each result needs an analysis_id."})

    # The same content analysed twice must not count as two linked items.
    unique = {}
    for r in results:
        key = (r.get("source") or {}).get("sha256") or r["analysis_id"]
        unique.pop(key, None)
        unique[key] = r
    results = list(unique.values())

    urls = list(body.urls)
    if results:  # only the current item's links belong in its report
        urls += results[-1].get("entities", {}).get("urls", [])

    graph = build_graph(results)
    for d in body.domains:
        graph.add_node(f"domain:{d.lower()}", kind="domain", label=d.lower())
    correlations = find_correlations(graph)

    # The last result is treated as the one the user is looking at.
    response = dict(results[-1]) if results else {}
    incident = None
    if results:  # report only connections that involve the current item
        current = response["analysis_id"]
        correlations = [c for c in correlations if current in c["related_ids"]]
        incident = build_incident(results, correlations)
    response["intelligence"] = {
        "urls": check_urls(urls),
        "domains": [],  # live domain lookups: only if time remains
        "correlations": correlations,
        "graph": to_json(graph),
        "incident": incident,
    }
    if incident and response["analysis_id"] in incident["related_ids"]:
        response["risk_score"] = incident["risk_score"]
        response["risk_level"] = incident["risk_level"]
        response["findings"] = response.get("findings", []) + [
            {"id": c["id"], "type": "Linked to another item", "category": "inconsistency",
             "dimension": "security", "severity": c["severity"], "evidence": c["evidence"],
             "explanation": c["explanation"], "source": "intelligence.correlation",
             "confidence": "medium", "weight": 1.0}
            for c in correlations if response["analysis_id"] in c["related_ids"] and c["severity"] != "Low"]
    return response
