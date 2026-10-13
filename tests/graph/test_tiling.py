"""Graph tiling and summarization keep a large graph viewable."""

from __future__ import annotations

from trustmesh.graph import build_graph, to_graphology
from trustmesh.graph.tiling import escalation_priority_nodes, tile_graph
from trustmesh.ingest.generator import generate_environment
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.reach.analyzer import analyze_graph


def test_small_graph_is_not_tiled() -> None:
    graphology = to_graphology(build_graph(build_starter_org()))
    tile = tile_graph(graphology, limit=1000)
    assert tile["meta"]["tiled"] is False
    assert tile["meta"]["shown"] == tile["meta"]["total_nodes"]
    assert len(tile["nodes"]) == len(graphology["nodes"])


def test_large_graph_collapses_to_budget() -> None:
    env = generate_environment(400, seed=3)
    graph = build_graph(env)
    graphology = to_graphology(graph)
    priority = escalation_priority_nodes(analyze_graph(env, graph))
    limit = len(priority) + 40
    tile = tile_graph(graphology, limit=limit, priority=priority)

    assert tile["meta"]["tiled"] is True
    assert tile["meta"]["shown"] <= limit
    assert tile["meta"]["collapsed"] > 0
    # Every node is accounted for: shown real nodes plus collapsed ones.
    assert tile["meta"]["shown"] + tile["meta"]["collapsed"] == len(graphology["nodes"])
    # Escalation-relevant nodes are always kept.
    shown_keys = {n["key"] for n in tile["nodes"]}
    assert priority <= shown_keys
    # Super-nodes summarize the rest.
    assert any(n["attributes"]["kind"] == "summary" for n in tile["nodes"])


def test_focus_mode_keeps_a_local_neighborhood() -> None:
    graphology = to_graphology(build_graph(build_starter_org()))
    focus = "arn:aws:iam::111122223333:user/alice"
    tile = tile_graph(graphology, focus=focus, radius=1, limit=3)
    shown = {n["key"] for n in tile["nodes"]}
    assert focus in shown
    assert tile["meta"]["shown"] <= 3
