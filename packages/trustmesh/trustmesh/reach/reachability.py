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

from trustmesh.graph.model import IdentityGraph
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

    Computed by reverse reachability once per sensitive resource rather than a
    control closure once per source. For each resource, a multi-source BFS runs
    backward over control edges from every principal that can directly access it,
    yielding every source that can reach an accessor and the shortest route. This
    is linear per resource instead of quadratic over sources, which is what lets
    the analysis scale.
    """

    # Admin-equivalent principals can access every resource; the builder does not
    # emit their access edges (they are terminal), so treat them as universal
    # accessors of every sensitive resource here.
    admin_nodes = [n.node_id for n in graph.identities() if is_admin(n.node_id)]

    results: list[SensitiveAccess] = []
    for resource in graph.resources():
        sensitivity = resource.attrs.get("sensitivity", "none")
        if sensitivity == "none":
            continue
        access_by_node: dict[str, PermissionEdge] = {}
        for edge in graph.in_edges(resource.node_id):
            if edge.verb is EdgeVerb.CAN_ACCESS:
                access_by_node.setdefault(edge.src, edge)
        for admin_node in admin_nodes:
            access_by_node.setdefault(
                admin_node,
                PermissionEdge(
                    src=admin_node,
                    dst=resource.node_id,
                    verb=EdgeVerb.CAN_ACCESS,
                    action="*",
                ),
            )
        if not access_by_node:
            continue
        results.extend(
            _reverse_sensitive_reach(
                graph, resource.node_id, sensitivity, access_by_node, is_admin
            )
        )
    return sorted(results, key=lambda a: (a.source_id, a.resource_arn))


def _reverse_sensitive_reach(
    graph: IdentityGraph,
    resource_arn: str,
    sensitivity: str,
    access_by_node: dict[str, PermissionEdge],
    is_admin: IsAdmin,
) -> list[SensitiveAccess]:
    # BFS backward over control edges from every accessor at once. ``toward`` maps
    # a node to the control edge that carries it one hop closer to an accessor, so
    # a forward via-path can be reconstructed.
    accessors = set(access_by_node)
    toward: dict[str, PermissionEdge] = {}
    visited = set(accessors)
    queue: deque[str] = deque(accessors)
    while queue:
        current = queue.popleft()
        for edge in graph.in_edges(current):
            if edge.verb not in CONTROL_EDGES or edge.src in visited:
                continue
            visited.add(edge.src)
            toward[edge.src] = edge
            queue.append(edge.src)

    findings: list[SensitiveAccess] = []
    for source in visited:
        if is_admin(source):
            continue
        via = _forward_via(source, toward, accessors)
        endpoint = via[-1].dst if via else source
        # Every node the walk visited leads back to an accessor: the endpoint is one.
        access_edge = access_by_node[endpoint]
        findings.append(
            SensitiveAccess(
                source_id=source,
                resource_arn=resource_arn,
                sensitivity=sensitivity,
                via=via,
                access_edge=access_edge,
                conditional=path_confidence((*via, access_edge)),
            )
        )
    return findings


def _forward_via(
    source: str, toward: dict[str, PermissionEdge], accessors: set[str]
) -> tuple[PermissionEdge, ...]:
    chain: list[PermissionEdge] = []
    node = source
    while node not in accessors and node in toward:
        edge = toward[node]
        chain.append(edge)
        node = edge.dst
    return tuple(chain)


def _techniques_for(edges: list[PermissionEdge]) -> tuple[str, ...]:
    ids: list[str] = []
    for edge in edges:
        technique = match_edge(edge)
        if technique is not None and technique.technique_id not in ids:
            ids.append(technique.technique_id)
    return tuple(ids)
