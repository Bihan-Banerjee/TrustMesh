"""Tile and summarize a large graph so the UI never has to load all of it.

Two strategies, combined:

- Tiling: return only the neighborhood the viewer cares about, either a radius
  around a focus node or the escalation-relevant core, capped at a node budget.
- Summarization: everything outside that set is collapsed into super-nodes grouped
  by kind and account (a single "+N identities" node), with the edges to them
  aggregated, so the shape of the rest of the graph is still visible without
  shipping thousands of nodes.

The output is the same graphology shape the frontend already renders, plus a
``meta`` block describing what was shown and collapsed.
"""

from __future__ import annotations

from collections import deque
from typing import Any

GraphologyNode = dict[str, Any]
Graphology = dict[str, Any]


def _adjacency(edges: list[dict[str, Any]]) -> dict[str, set[str]]:
    adj: dict[str, set[str]] = {}
    for edge in edges:
        adj.setdefault(edge["source"], set()).add(edge["target"])
        adj.setdefault(edge["target"], set()).add(edge["source"])
    return adj


def _group_key(node: GraphologyNode) -> str:
    attrs = node.get("attributes", {})
    kind = attrs.get("kind", "node")
    account = attrs.get("account", "")
    if kind == "resource":
        label = attrs.get("service", "resource")
    elif attrs.get("external") == "true":
        label = "external"
    else:
        label = attrs.get("type", "identity")
    return f"{label}@{account}" if account else label


def _select(
    nodes: dict[str, GraphologyNode],
    adj: dict[str, set[str]],
    focus: str | None,
    radius: int,
    limit: int,
    priority: set[str],
) -> set[str]:
    if focus is not None:
        seeds: list[str] = [focus]
        max_depth = radius
    else:
        seeds = [k for k in nodes if k in priority]
        if not seeds:
            seeds = sorted(nodes, key=lambda k: -len(adj.get(k, set())))
        max_depth = 1

    included: set[str] = set()
    queue: deque[tuple[str, int]] = deque()
    for seed in seeds:
        if len(included) >= limit:
            break
        if seed in nodes and seed not in included:
            included.add(seed)
            queue.append((seed, 0))

    while queue and len(included) < limit:
        node, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for neighbor in sorted(adj.get(node, set())):
            if neighbor not in included and len(included) < limit:
                included.add(neighbor)
                queue.append((neighbor, depth + 1))
    return included


def tile_graph(
    graphology: Graphology,
    *,
    focus: str | None = None,
    radius: int = 1,
    limit: int = 400,
    priority: set[str] | None = None,
) -> Graphology:
    """Return a bounded, summarized view of ``graphology``.

    ``focus`` restricts to a radius around one node; otherwise the escalation-
    relevant ``priority`` nodes (and their immediate neighbors) are kept. Anything
    beyond ``limit`` nodes is collapsed into grouped super-nodes.
    """

    nodes = {n["key"]: n for n in graphology["nodes"]}
    edges = graphology["edges"]
    total = len(nodes)
    priority = priority or set()
    if focus is not None and focus not in nodes:
        focus = None

    included = _select(nodes, _adjacency(edges), focus, radius, limit, priority)

    if len(included) >= total:
        return {
            "nodes": graphology["nodes"],
            "edges": graphology["edges"],
            "meta": {
                "total_nodes": total,
                "shown": total,
                "collapsed": 0,
                "supernodes": 0,
                "tiled": False,
            },
        }

    super_of: dict[str, str] = {}
    super_nodes: dict[str, GraphologyNode] = {}
    for key, node in nodes.items():
        if key in included:
            continue
        group = _group_key(node)
        sid = f"summary:{group}"
        super_of[key] = sid
        bucket = super_nodes.setdefault(
            sid,
            {
                "key": sid,
                "attributes": {
                    "label": "",
                    "kind": "summary",
                    "group": group,
                    "count": 0,
                },
            },
        )
        bucket["attributes"]["count"] += 1
    for bucket in super_nodes.values():
        count = bucket["attributes"]["count"]
        bucket["attributes"]["label"] = f"+{count} {bucket['attributes']['group']}"

    aggregated: dict[tuple[str, str, str], dict[str, Any]] = {}
    for edge in edges:
        src = (
            edge["source"] if edge["source"] in included else super_of.get(edge["source"])
        )
        dst = (
            edge["target"] if edge["target"] in included else super_of.get(edge["target"])
        )
        if src is None or dst is None:
            continue
        if src == dst and src in super_nodes:
            continue  # internal to a collapsed cluster
        verb = edge["attributes"].get("verb", "")
        key = (src, dst, verb)
        existing = aggregated.get(key)
        if existing is None:
            aggregated[key] = {
                "key": f"t{len(aggregated)}",
                "source": src,
                "target": dst,
                "attributes": {**edge["attributes"], "aggregated": 1},
            }
        else:
            existing["attributes"]["aggregated"] += 1

    result_nodes = [nodes[k] for k in included] + list(super_nodes.values())
    return {
        "nodes": result_nodes,
        "edges": list(aggregated.values()),
        "meta": {
            "total_nodes": total,
            "shown": len(included),
            "collapsed": total - len(included),
            "supernodes": len(super_nodes),
            "tiled": True,
        },
    }


def escalation_priority_nodes(result: Any) -> set[str]:
    """The nodes a tiled view should always keep: everything on a finding path."""

    priority: set[str] = set()
    for path in result.escalation_paths:
        priority.add(path.source_id)
        priority.add(path.target_id)
        for edge in path.edges:
            priority.add(edge.src)
            priority.add(edge.dst)
    for access in result.sensitive_access:
        priority.add(access.source_id)
        priority.add(access.resource_arn)
    return priority
