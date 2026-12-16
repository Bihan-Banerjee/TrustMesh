"""Reachability queries: who can reach a node, and what a principal can reach.

``who_can_reach(target)`` walks the graph backward from ``target``: every
principal that can come to control it (through assume, run-as, credential
minting, or policy rewriting), or, for a resource, control something that can
access it. ``what_can(source)`` walks forward: every identity ``source`` can come
to control, and every resource those identities can access.

Both use breadth-first search, so each hit carries a shortest route as the exact
chain of edges (with statement provenance), and the walk visits each node once,
which keeps it linear in the size of the graph. Admin-equivalent principals can
reach everything; they are reported as such rather than expanded.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any, Literal

from trustmesh.graph.model import IdentityGraph, NodeKind
from trustmesh.ir.edges import EdgeVerb, PermissionEdge
from trustmesh.reach.model import path_confidence
from trustmesh.reach.reachability import ADMIN_GRANT_EDGES, CONTROL_EDGES, IsAdmin

Direction = Literal["who-can-reach", "what-can"]


class UnknownNode(KeyError):
    """The queried node is not in the graph."""


@dataclass(frozen=True)
class ReachHit:
    node_id: str
    kind: str  # "identity" or "resource"
    via: tuple[PermissionEdge, ...]
    admin: bool = False
    sensitivity: str = "none"

    @property
    def conditional(self) -> bool:
        return path_confidence(self.via) if self.via else False

    @property
    def hops(self) -> int:
        return len(self.via)


@dataclass
class ReachResult:
    direction: Direction
    subject: str
    hits: list[ReachHit] = field(default_factory=list)
    # what-can only: the source can become admin-equivalent (and so reach anything).
    admin: bool = False

    @property
    def identities(self) -> list[ReachHit]:
        return [h for h in self.hits if h.kind == NodeKind.IDENTITY.value]

    @property
    def resources(self) -> list[ReachHit]:
        return [h for h in self.hits if h.kind == NodeKind.RESOURCE.value]


def _require(graph: IdentityGraph, node_id: str) -> None:
    if node_id not in graph.nodes:
        raise UnknownNode(node_id)


def _chain(
    node: str, parent: dict[str, PermissionEdge], forward: bool
) -> tuple[PermissionEdge, ...]:
    """Edges from the BFS root to ``node`` (forward) or from ``node`` to the root."""

    chain: list[PermissionEdge] = []
    while node in parent:
        edge = parent[node]
        chain.append(edge)
        node = edge.src if forward else edge.dst
    return tuple(reversed(chain)) if forward else tuple(chain)


def _sensitivity(graph: IdentityGraph, node_id: str) -> str:
    return graph.nodes[node_id].attrs.get("sensitivity", "none")


def who_can_reach(graph: IdentityGraph, target: str, is_admin: IsAdmin) -> ReachResult:
    """Every principal that can reach ``target``, each with a shortest route."""

    _require(graph, target)
    node = graph.nodes[target]
    result = ReachResult("who-can-reach", target)

    parent: dict[str, PermissionEdge] = {}  # node -> edge one hop closer to target
    seeds: list[str] = []
    if node.kind is NodeKind.RESOURCE:
        for edge in graph.in_edges(target):
            if edge.verb is EdgeVerb.CAN_ACCESS and edge.src not in parent:
                parent[edge.src] = edge
                seeds.append(edge.src)
    else:
        seeds.append(target)
    # Admin-equivalent principals reach every node, but the graph has no edges
    # out of them (they are terminal), so they seed the walk too: whoever can
    # control an admin reaches the target through it.
    seeds += [
        i.node_id
        for i in graph.identities()
        if i.node_id not in seeds and i.node_id != target and is_admin(i.node_id)
    ]
    visited = set(seeds)
    queue: deque[str] = deque(seeds)
    while queue:
        current = queue.popleft()
        for edge in graph.in_edges(current):
            if edge.verb not in CONTROL_EDGES or edge.src in visited:
                continue
            visited.add(edge.src)
            parent[edge.src] = edge
            queue.append(edge.src)

    for source in sorted(visited - {target}):
        result.hits.append(
            ReachHit(
                node_id=source,
                kind=graph.nodes[source].kind.value
                if source in graph.nodes
                else "identity",
                via=_chain(source, parent, forward=False),
                admin=is_admin(source),
            )
        )
    result.hits.sort(key=lambda h: (h.hops == 0 and h.admin, h.hops, h.node_id))
    return result


def what_can(graph: IdentityGraph, source: str, is_admin: IsAdmin) -> ReachResult:
    """Every identity ``source`` can control and every resource it can access."""

    _require(graph, source)
    result = ReachResult("what-can", source)
    parent: dict[str, PermissionEdge] = {}  # node -> edge that first reached it
    controlled = {source}
    queue: deque[str] = deque([source])
    while queue:
        current = queue.popleft()
        for edge in graph.out_edges(current):
            if edge.verb not in CONTROL_EDGES or edge.dst in controlled:
                continue
            controlled.add(edge.dst)
            parent[edge.dst] = edge
            queue.append(edge.dst)

    resources: dict[str, tuple[PermissionEdge, ...]] = {}
    # Visit controlled identities nearest first, so each resource keeps its
    # shortest route.
    order = sorted(controlled, key=lambda n: (len(_chain(n, parent, True)), n))
    for identity in order:
        route = _chain(identity, parent, forward=True)
        if identity != source:
            result.hits.append(
                ReachHit(
                    node_id=identity,
                    kind=graph.nodes[identity].kind.value,
                    via=route,
                    admin=is_admin(identity),
                )
            )
        for edge in graph.out_edges(identity):
            if edge.verb is EdgeVerb.CAN_ACCESS and edge.dst not in resources:
                resources[edge.dst] = (*route, edge)
            # Granting admin to something you control is a self-escalation.
            if edge.verb in ADMIN_GRANT_EDGES and edge.dst in controlled:
                result.admin = True
    admins = [n for n in order if is_admin(n)]
    result.admin = result.admin or bool(admins)
    if admins:
        # An admin-equivalent identity can access every resource; the route ends
        # at the nearest admin.
        route = _chain(admins[0], parent, forward=True)
        for resource in graph.resources():
            resources.setdefault(resource.node_id, route)
    for arn, route in sorted(resources.items()):
        result.hits.append(
            ReachHit(
                node_id=arn,
                kind=NodeKind.RESOURCE.value,
                via=route,
                sensitivity=_sensitivity(graph, arn) if arn in graph.nodes else "none",
            )
        )
    return result


def resolve_node(graph: IdentityGraph, name: str) -> str:
    """A node id from a full ARN, or from a name that matches exactly one node."""

    if name in graph.nodes:
        return name
    wanted = name.lower()
    matches = [
        n.node_id
        for n in graph.nodes.values()
        if n.label.lower() == wanted
        or n.node_id.lower().endswith(("/" + wanted, ":" + wanted))
    ]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise UnknownNode(f"no node named {name!r}")
    raise UnknownNode(
        f"{name!r} matches {len(matches)} nodes; use the full ARN: "
        + ", ".join(sorted(matches)[:6])
    )


def run_query(
    graph: IdentityGraph, direction: Direction, node: str, is_admin: IsAdmin
) -> ReachResult:
    if direction == "who-can-reach":
        return who_can_reach(graph, node, is_admin)
    return what_can(graph, node, is_admin)


def reach_to_dict(
    result: ReachResult, graph: IdentityGraph | None = None
) -> dict[str, Any]:
    """The JSON shape served by the API and printed by ``--format json``."""

    def label(node_id: str) -> str:
        if graph is not None and node_id in graph.nodes and graph.nodes[node_id].label:
            return graph.nodes[node_id].label
        return node_id.rsplit("/", 1)[-1]

    return {
        "direction": result.direction,
        "subject": result.subject,
        "subject_label": label(result.subject),
        "admin": result.admin,
        "count": len(result.hits),
        "hits": [
            {
                "node_id": h.node_id,
                "label": label(h.node_id),
                "kind": h.kind,
                "admin": h.admin,
                "sensitivity": h.sensitivity,
                "hops": h.hops,
                "conditional": h.conditional,
                "via": [
                    {
                        "src": e.src,
                        "dst": e.dst,
                        "dst_label": label(e.dst),
                        "verb": e.verb.value,
                        "action": e.action,
                        "granted_by": [f"{r.policy_id}#{r.sid}" for r in e.granted_by],
                    }
                    for e in h.via
                ],
            }
            for h in result.hits
        ],
    }
