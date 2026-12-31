"""Run from the project root:  python -m intelligence_engine.try_graph"""
import json
from pathlib import Path

from intelligence_engine.graph_builder import build_graph, find_correlations

folder = Path(__file__).parent / "samples"
results = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(folder.glob("*.json"))]

graph = build_graph(results)
print("Nodes:", list(graph.nodes))
print("Correlations:", find_correlations(graph))
