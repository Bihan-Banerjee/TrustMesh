"""Reachability traversal over the identity-resource graph.

The traversal models an attacker's growing control. Starting from a principal,
some edges let the attacker come to control the destination (assume it, run code
as it, mint its credentials, or rewrite its trust policy); other edges let the
attacker grant administrative permissions to a destination they already control.

An escalation path ends either by reaching a node that already holds
administrative privileges, or by an attacker granting admin to a principal they
control (the classic self-attach). Every path records the exact chain of edges,
each of which carries the statement provenance from the evaluator.

This pure-Python enumeration is correct and is the reference for the Phase 5
native reachability core. It bounds work with a maximum depth and a per-source
path cap so a dense graph cannot explode the search.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable

from trustmesh.graph.model import IdentityGraph, NodeKind
from trustmesh.ir.edges import EdgeVerb, PermissionEdge
from trustmesh.reach.model import (
    EscalationKind,
    EscalationPath,
    SensitiveAccess,
    path_confidence,
)
from trustmesh.reach.techniques import match_edge

# Edges by which an attacker comes to control the destination node.
CONTROL_EDGES = frozenset(
    {
        EdgeVerb.CAN_ASSUME,
        EdgeVerb.CAN_RUN_AS,
        EdgeVerb.CAN_CREATE_CREDENTIAL,
        EdgeVerb.CAN_MODIFY_POLICY_OF,
    }
)

# Edges by which an attacker grants admin to a destination they control.
ADMIN_GRANT_EDGES = frozenset({EdgeVerb.CAN_ATTACH_POLICY_TO})

DEFAULT_MAX_DEPTH = 8
DEFAULT_MAX_PATHS_PER_SOURCE = 200

IsAdmin = Callable[[str], bool]


def find_escalation_paths(
    graph: IdentityGraph,
    is_admin: IsAdmin,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_paths_per_source: int = DEFAULT_MAX_PATHS_PER_SOURCE,
) -> list[EscalationPath]:
    """Enumerate privilege-escalation paths for every non-admin principal."""

    results: list[EscalationPath] = []
    for node in graph.identities():
        if is_admin(node.node_id):
            continue
        results.extend(
            _enumerate_from_source(
                graph,
                node.node_id,
                is_admin,
                max_depth=max_depth,
                max_paths=max_paths_per_source,
            )
        )
    results.sort(key=lambda p: (p.source_id, p.length, p.signature()))
    return results


def _enumerate_from_source(
    graph: IdentityGraph,
    source_id: str,
    is_admin: IsAdmin,
    *,
    max_depth: int,
    max_paths: int,
) -> list[EscalationPath]:
    found: dict[tuple[str, ...], EscalationPath] = {}

    def record(target_id: str, kind: EscalationKind, edges: list[PermissionEdge]) -> None:
        path = EscalationPath(
            source_id=source_id,
            target_id=target_id,
            kind=kind,
            edges=tuple(edges),
            technique_ids=_techniques_for(edges),
            conditional=path_confidence(tuple(edges)),
        )
        found.setdefault(path.signature(), path)

    def dfs(current: str, path: list[PermissionEdge], visited: frozenset[str]) -> None:
        if len(found) >= max_paths:
            return
        if path and is_admin(current):
            record(current, EscalationKind.REACH_ADMIN, path)
            return

        controlled = {source_id} | {edge.dst for edge in path}
        for edge in graph.out_edges(current):
            if edge.verb in ADMIN_GRANT_EDGES and edge.dst in controlled:
                record(edge.dst, EscalationKind.SELF_ESCALATION, [*path, edge])

        if len(path) >= max_depth:
            return
        for edge in graph.out_edges(current):
            if edge.verb in CONTROL_EDGES and edge.dst not in visited:
                dfs(edge.dst, [*path, edge], visited | {edge.dst})

    dfs(source_id, [], frozenset({source_id}))
    return list(found.values())


def find_sensitive_access(
    graph: IdentityGraph, is_admin: IsAdmin
) -> list[SensitiveAccess]:
    """Find non-admin principals that can reach a sensitive resource.

    One finding is kept per (source, resource): the shortest route the source has
    to reach that resource, since that is the cheapest exploitation for an
    attacker and the clearest thing to report and remediate.
    """

    best: dict[tuple[str, str], SensitiveAccess] = {}
    for node in graph.identities():
        if is_admin(node.node_id):
            continue
        controlled, parent = _controlled_closure(graph, node.node_id)
        for controlled_id in controlled:
            for edge in graph.out_edges(controlled_id):
                if edge.verb is not EdgeVerb.CAN_ACCESS:
                    continue
                resource = graph.nodes.get(edge.dst)
                if resource is None or resource.kind is not NodeKind.RESOURCE:
                    continue
                sensitivity = resource.attrs.get("sensitivity", "none")
                if sensitivity == "none":
                    continue
                via = _reconstruct(parent, node.node_id, controlled_id)
                key = (node.node_id, edge.dst)
                existing = best.get(key)
                if existing is not None and len(existing.via) <= len(via):
                    continue
                best[key] = SensitiveAccess(
                    source_id=node.node_id,
                    resource_arn=edge.dst,
                    sensitivity=sensitivity,
                    via=via,
                    access_edge=edge,
                    conditional=path_confidence((*via, edge)),
                )
    return sorted(best.values(), key=lambda a: (a.source_id, a.resource_arn))


def _controlled_closure(
    graph: IdentityGraph, source_id: str
) -> tuple[set[str], dict[str, PermissionEdge]]:
    """BFS over control edges: which nodes the source comes to control."""

    controlled = {source_id}
    parent: dict[str, PermissionEdge] = {}
    queue: deque[str] = deque([source_id])
    while queue:
        current = queue.popleft()
        for edge in graph.out_edges(current):
            if edge.verb in CONTROL_EDGES and edge.dst not in controlled:
                controlled.add(edge.dst)
                parent[edge.dst] = edge
                queue.append(edge.dst)
    return controlled, parent


def _reconstruct(
    parent: dict[str, PermissionEdge], source_id: str, target_id: str
) -> tuple[PermissionEdge, ...]:
    chain: list[PermissionEdge] = []
    node = target_id
    while node != source_id and node in parent:
        edge = parent[node]
        chain.append(edge)
        node = edge.src
    chain.reverse()
    return tuple(chain)


def _techniques_for(edges: list[PermissionEdge]) -> tuple[str, ...]:
    ids: list[str] = []
    for edge in edges:
        technique = match_edge(edge)
        if technique is not None and technique.technique_id not in ids:
            ids.append(technique.technique_id)
    return tuple(ids)
