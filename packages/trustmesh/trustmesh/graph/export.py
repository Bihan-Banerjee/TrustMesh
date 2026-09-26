"""Export the identity-resource graph to external formats.

- ``to_graphology`` produces the JSON shape the React frontend (graphology plus
  Sigma.js) loads directly, so the browser never recomputes the graph.
- ``to_networkx`` builds a NetworkX MultiDiGraph, used for prototyping and as a
  benchmark baseline against the native reachability core. NetworkX is an
  optional dependency; importing this function without it raises a clear error.
"""

from __future__ import annotations

from typing import Any

from trustmesh.graph.model import IdentityGraph


def to_graphology(graph: IdentityGraph) -> dict[str, Any]:
    """Serialize to the graphology JSON format consumed by the frontend."""

    nodes = [
        {
            "key": node.node_id,
            "attributes": {"label": node.label, "kind": node.kind.value, **node.attrs},
        }
        for node in graph.nodes.values()
    ]
    edges = [
        {
            "key": f"e{index}",
            "source": edge.src,
            "target": edge.dst,
            "attributes": {
                "verb": edge.verb.value,
                "action": edge.action,
                "confidence": edge.confidence.value,
                "granted_by": [
                    {"policy_id": ref.policy_id, "sid": ref.sid, "kind": ref.kind}
                    for ref in edge.granted_by
                ],
                "gating_conditions": edge.gating_conditions,
            },
        }
        for index, edge in enumerate(graph.edges)
    ]
    return {"nodes": nodes, "edges": edges}


def to_networkx(graph: IdentityGraph) -> Any:
    """Build a NetworkX MultiDiGraph. Requires the optional ``networkx`` extra."""

    try:
        import networkx as nx
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "networkx is required for to_networkx; install the 'graph' extra"
        ) from exc

    result = nx.MultiDiGraph()
    for node in graph.nodes.values():
        result.add_node(
            node.node_id, label=node.label, kind=node.kind.value, **node.attrs
        )
    for edge in graph.edges:
        result.add_edge(
            edge.src,
            edge.dst,
            verb=edge.verb.value,
            action=edge.action,
            confidence=edge.confidence.value,
        )
    return result
