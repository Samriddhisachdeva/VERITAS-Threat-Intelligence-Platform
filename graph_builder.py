"""Campaign-level threat correlation.

Builds a graph of analysed items and the entities they share. Every edge
records its relationship type, whether it is a confirmed shared entity or an
inferred similarity, and a plain explanation of why the edge exists.
"""
from __future__ import annotations

import re
from difflib import SequenceMatcher
from itertools import combinations

import networkx as nx

COMMON_DOMAINS = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "icloud.com",
                  "forms.gle", "google.com", "bit.ly", "tinyurl.com", "linkedin.com", "facebook.com",
                  "instagram.com", "youtube.com", "whatsapp.com", "wa.me", "t.me", "microsoft.com", "office.com"}
COMMON_AMOUNTS = {"inr:0.00"}


def label_for(r: dict) -> str:
    src = r.get("source") or {}
    return src.get("sender") or src.get("filename") or f"{r.get('content_type', 'item')} {r['analysis_id']}"


def _add_edge(graph: nx.Graph, a: str, b: str, *, relationship: str, basis: str, explanation: str,
              weight: float = 1.0, confidence: str = "medium", evidence: str = ""):
    if a == b:
        return
    if graph.has_edge(a, b):
        data = graph[a][b]
        if relationship in data.get("relationship", ""):
            return
        data["relationship"] = data["relationship"] + "," + relationship
        data["weight"] = max(data.get("weight", 1.0), weight)
        if explanation not in data.get("explanation", ""):
            data["explanation"] = data["explanation"] + " " + explanation
        return
    graph.add_edge(a, b, relationship=relationship, basis=basis, explanation=explanation,
                   weight=weight, confidence=confidence, evidence=evidence)


def _tokens(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9]{4,}", (text or "").lower())
    stop = {"this", "that", "with", "your", "have", "will", "from", "they", "what", "when", "which",
            "there", "their", "about", "into", "please", "message", "document", "found"}
    return {w for w in words if w not in stop}


def build_graph(results: list[dict]) -> nx.Graph:
    graph = nx.Graph()
    for r in results:
        item = r["analysis_id"]
        graph.add_node(item, kind="item", label=label_for(r), risk=r.get("risk_score", 0))
        graph.nodes[item]["_entity_sets"] = {}
        entities = r.get("entities") or {}
        src = r.get("source") or {}

        # Confirmed shared entities: exact normalised values.
        indicator_groups = {
            "domain": [d.lower() for d in entities.get("domains", []) if d and d.lower() not in COMMON_DOMAINS],
            "sender": [s.lower() for s in entities.get("senders", []) if s],
            "email": [e.lower() for e in entities.get("emails", []) if e],
            "phone": [re.sub(r"\D", "", p)[-10:] for p in entities.get("phones", []) if re.sub(r"\D", "", p)[-10:]],
            "amount": [a.lower().replace(" ", "") for a in entities.get("amounts", [])
                       if a.lower().replace(" ", "") not in COMMON_AMOUNTS],
            "attachment": [a.lower() for a in entities.get("attachments", []) if a],
            "hash": [x.split(":", 1)[-1].lower() for x in entities.get("other", []) if str(x).startswith("sha256:")],
        }
        for kind, values in indicator_groups.items():
            graph.nodes[item]["_entity_sets"][kind] = set(values)
            for value in dict.fromkeys(values):
                node_id = f"{kind}:{value}"
                graph.add_node(node_id, kind=kind, label=value)
                _add_edge(graph, item, node_id, relationship=f"shared_{kind}",
                          basis="confirmed_shared_entity",
                          explanation=f"This item contains the {kind} '{value}'.",
                          weight=1.0, confidence="high", evidence=value)
        if src.get("sender_name"):
            graph.nodes[item]["_entity_sets"]["sender_name"] = {src["sender_name"].lower()}
        if src.get("sender_domain"):
            d = src["sender_domain"].lower()
            if d not in COMMON_DOMAINS:
                graph.add_node(f"domain:{d}", kind="domain", label=d)

        # Finding text for inferred content similarity, and impersonated brands.
        finding_text = " ".join(
            f"{f.get('type', '')} {f.get('explanation', '')} {f.get('evidence', '')}"
            for f in r.get("findings", [])[:20]
        ) + " " + (r.get("summary") or "")
        graph.nodes[item]["_tokens"] = _tokens(finding_text)
        brands = set()
        for f in r.get("findings", []):
            if f.get("category") == "impersonation" or "brand" in f.get("type", "").lower():
                brands |= set(re.findall(r"'([A-Za-z]{4,})'", f.get("explanation", "")))
        graph.nodes[item]["_brands"] = {b.lower() for b in brands}
        graph.nodes[item]["_sender_name"] = {(src.get("sender_name") or "").lower()} - {""}

    # Inferred similarity relationships between items.
    for a, b in combinations(list(graph.nodes), 2):
        na, nb = graph.nodes[a], graph.nodes[b]
        if na.get("kind") != "item" or nb.get("kind") != "item":
            continue
        # Similar sender display name with different exact address.
        for name_a in na.get("_sender_name", set()):
            for name_b in nb.get("_sender_name", set()):
                ratio = SequenceMatcher(None, name_a, name_b).ratio()
                if ratio >= 0.8 and na["_entity_sets"].get("sender") != nb["_entity_sets"].get("sender"):
                    _add_edge(graph, a, b, relationship="similar_sender_identity", basis="inferred_similarity",
                              explanation=f"Both items use a very similar sender name (similarity {ratio:.2f}). "
                                          "This is inferred, not a confirmed shared identity.",
                              weight=0.8, confidence="medium", evidence=f"{name_a} ~ {name_b}")
        # Similar deceptive content.
        ta, tb = na.get("_tokens", set()), nb.get("_tokens", set())
        if len(ta) >= 4 and len(tb) >= 4:
            jaccard = len(ta & tb) / len(ta | tb)
            if jaccard >= 0.45:
                _add_edge(graph, a, b, relationship="similar_deceptive_content", basis="inferred_similarity",
                          explanation=f"The findings and wording overlap strongly (token overlap {jaccard:.2f}). "
                                      "This suggests a common playbook, not confirmed identity.",
                          weight=round(jaccard, 2), confidence="low",
                          evidence=", ".join(sorted(ta & tb)[:6]))
        # Same organisation impersonation pattern.
        shared_brands = na.get("_brands", set()) & nb.get("_brands", set())
        if shared_brands and na["_entity_sets"].get("domain", set()) != nb["_entity_sets"].get("domain", set()):
            brand = sorted(shared_brands)[0]
            _add_edge(graph, a, b, relationship="organisation_impersonation", basis="inferred_similarity",
                      explanation=f"Both items appear to imitate '{brand}' while using different domains. "
                                  "They may be part of one campaign.",
                      weight=0.9, confidence="medium", evidence=brand)
    return graph


def find_correlations(graph: nx.Graph) -> list[dict]:
    """Return one correlation per entity node shared by two or more items, plus inferred links."""
    found: list[dict] = []
    for node, data in graph.nodes(data=True):
        if data["kind"] == "item" or graph.degree(node) < 2:
            continue
        items = sorted(n for n in graph.neighbors(node) if graph.nodes[n].get("kind") == "item")
        if len(items) < 2:
            continue
        kind = data["kind"]
        worst = max(graph.nodes[i]["risk"] for i in items)
        severity = "High" if worst >= 50 else "Moderate" if worst >= 25 else "Low"
        found.append({
            "id": f"C{len(found) + 1}", "type": f"shared_{kind}",
            "relationship": f"shared_{kind}", "basis": "confirmed_shared_entity",
            "severity": severity, "confidence": "high",
            "explanation": f"{len(items)} analysed items share the exact {kind} '{data['label']}'.",
            "evidence": data["label"], "related_ids": items,
            "why": [f"Exact match on {kind}: {data['label']}"],
        })
    for a, b, data in graph.edges(data=True):
        if graph.nodes[a].get("kind") != "item" or graph.nodes[b].get("kind") != "item":
            continue
        if data.get("basis") != "inferred_similarity":
            continue
        worst = max(graph.nodes[a]["risk"], graph.nodes[b]["risk"])
        severity = "High" if worst >= 50 else "Moderate" if worst >= 25 else "Low"
        found.append({
            "id": f"C{len(found) + 1}", "type": data.get("relationship", "similarity"),
            "relationship": data.get("relationship", "similarity"),
            "basis": data.get("basis", "inferred_similarity"),
            "severity": severity, "confidence": data.get("confidence", "low"),
            "explanation": data.get("explanation", "The items are similar."),
            "evidence": data.get("evidence", ""), "related_ids": sorted([a, b]),
            "why": [data.get("explanation", "Inferred similarity.")],
        })
    return found


def to_json(graph: nx.Graph) -> dict:
    return {
        "nodes": [{"id": n, "label": d["label"], "type": d["kind"], "risk": d.get("risk")}
                  for n, d in graph.nodes(data=True)],
        "edges": [{
            "source": a, "target": b, "label": d.get("relationship", "related"), "weight": d.get("weight", 1.0),
            "relationship": d.get("relationship", "related"), "basis": d.get("basis", "confirmed_shared_entity"),
            "explanation": d.get("explanation", ""), "confidence": d.get("confidence", "medium"),
        } for a, b, d in graph.edges(data=True)],
    }
