"""Scoring, preconditions and reachability edge cases."""

from __future__ import annotations

from trustmesh.graph import build_graph
from trustmesh.graph.model import GraphNode, IdentityGraph, NodeKind
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.ir.edges import EdgeVerb, PermissionEdge
from trustmesh.ir.models import Environment
from trustmesh.reach.analyzer import admin_ids, analyze_graph
from trustmesh.reach.model import AnalysisResult
from trustmesh.reach.query import ReachResult, reach_to_dict, what_can
from trustmesh.reach.reachability import (
    EscalationKind,
    EscalationPath,
    find_escalation_paths,
    find_sensitive_access,
)
from trustmesh.reach.report import result_to_dict
from trustmesh.risk.preconditions import classify_key, preconditions_for
from trustmesh.risk.scoring import score_paths, score_severity_counts


def test_paths_scored_without_admin_knowledge_use_the_control_closure() -> None:
    env = build_starter_org()
    graph = build_graph(env)
    result = analyze_graph(env, graph)
    admins = admin_ids(env)
    informed = {
        s.path.signature(): s
        for s in score_paths(graph, env, result, admins.__contains__)
    }
    blind = score_paths(graph, env, result, lambda node: False)
    assert len(blind) == len(informed)
    reach = [s for s in blind if s.path.kind is EscalationKind.REACH_ADMIN]
    assert reach
    for scored in reach:
        baseline = informed[scored.path.signature()]
        assert scored.components.blast_radius <= baseline.components.blast_radius
        assert (
            scored.components.reachable_resource_count
            <= baseline.components.reachable_resource_count
        )


def test_condition_keys_are_classified() -> None:
    assert classify_key("aws:RequestTag/team") == ("request-tag", True)
    assert classify_key("aws:ResourceTag/team") == ("resource-tag", False)
    assert classify_key("custom:thing") == ("unknown", False)


def test_preconditions_are_distinct_and_skip_unreadable_gates() -> None:
    edge = PermissionEdge(
        src="a",
        dst="b",
        verb=EdgeVerb.CAN_ASSUME,
        action="sts:AssumeRole",
        gating_conditions=[
            "StringEquals aws:RequestTag/team in [x] (unproven)",
            "StringEquals aws:RequestTag/team in [y] (unproven)",
            "garbled",
            "StringSoundsLike aws:RequestTag/team in [x] (unsupported)",
        ],
    )
    path = EscalationPath(
        source_id="a",
        target_id="b",
        kind=EscalationKind.REACH_ADMIN,
        edges=(edge,),
        technique_ids=(),
        conditional=True,
    )
    found = preconditions_for(path)
    assert [(p.operator, p.attacker_controllable) for p in found] == [
        ("StringEquals", True),
        ("StringSoundsLike", False),
    ]


def test_path_search_stops_at_its_depth_and_count_limits() -> None:
    env = build_starter_org()
    graph = build_graph(env)
    admins = admin_ids(env)
    every = find_escalation_paths(graph, admins.__contains__)
    capped = find_escalation_paths(graph, admins.__contains__, max_paths_per_source=1)
    shallow = find_escalation_paths(graph, admins.__contains__, max_depth=1)
    per_source: dict[str, int] = {}
    for path in capped:
        per_source[path.source_id] = per_source.get(path.source_id, 0) + 1
    assert set(per_source.values()) == {1}
    assert len(capped) < len(every)
    assert all(path.length <= 2 for path in shallow)
    assert len(shallow) < len(every)


def test_results_serialize_without_provenance() -> None:
    env = build_starter_org()
    result = analyze_graph(env, build_graph(env))
    plain = result_to_dict(result, include_provenance=False)
    assert all("edges" not in p for p in plain["escalation_paths"])
    assert all(
        "via" not in a and "access_edge" not in a for a in plain["sensitive_access"]
    )


def test_reach_results_label_nodes_with_or_without_a_graph() -> None:
    env = build_starter_org()
    graph = build_graph(env)
    admins = admin_ids(env)
    source = next(
        n.node_id for n in graph.identities() if n.node_id.endswith("user/alice")
    )
    result = what_can(graph, source, admins.__contains__)
    assert all(h.kind == "identity" for h in result.identities)
    bare = reach_to_dict(result)
    assert bare["subject_label"] == "alice"
    orphan = ReachResult(direction="what-can", subject="arn:aws:iam::1:role/gone")
    assert reach_to_dict(orphan, graph)["subject_label"] == "gone"


def _synthetic() -> IdentityGraph:
    graph = IdentityGraph()
    for node_id in ("a", "b", "c"):
        graph.add_node(GraphNode(node_id, NodeKind.IDENTITY, node_id))
    graph.add_node(
        GraphNode("plain", NodeKind.RESOURCE, "plain", {"sensitivity": "none"})
    )
    graph.add_node(GraphNode("vault", NodeKind.RESOURCE, "vault", {"sensitivity": "pii"}))
    graph.add_node(
        GraphNode("locked", NodeKind.RESOURCE, "locked", {"sensitivity": "secret"})
    )
    edges = [
        ("a", "b", EdgeVerb.CAN_ASSUME, "sts:AssumeRole"),
        ("b", "c", EdgeVerb.CAN_ASSUME, "sts:AssumeRole"),
        ("c", "vault", EdgeVerb.CAN_ACCESS, "s3:GetObject"),
        ("c", "b", EdgeVerb.CAN_ACCESS, "s3:GetObject"),
        ("a", "vault", EdgeVerb.MEMBER_OF, "odd"),
        ("b", "plain", EdgeVerb.CAN_ACCESS, "s3:GetObject"),
    ]
    for src, dst, verb, action in edges:
        graph.add_edge(PermissionEdge(src=src, dst=dst, verb=verb, action=action))
    return graph


def test_reach_and_scoring_on_a_hand_built_graph() -> None:
    graph = _synthetic()
    found = find_sensitive_access(graph, lambda node: False)
    assert {(a.source_id, a.resource_arn) for a in found} == {
        ("a", "vault"),
        ("b", "vault"),
        ("c", "vault"),
    }
    path = EscalationPath(
        source_id="a",
        target_id="b",
        kind=EscalationKind.REACH_ADMIN,
        edges=(graph.out_edges("a")[0],),
        technique_ids=(),
        conditional=False,
    )
    result = AnalysisResult(
        environment_id="synthetic", escalation_paths=[path], sensitive_access=found
    )
    env = Environment(environment_id="synthetic")
    (scored,) = score_paths(graph, env, result, lambda node: False)
    # a and b control c through the assume chain; c reaches the vault.
    assert scored.components.reachable_resource_count == 2
    counts = score_severity_counts([scored])
    assert sum(counts.values()) == 1 and counts[scored.severity.value] == 1
