"""The identity-resource graph model.

A deliberately small, dependency-free container. NetworkX and graphology exports
live in :mod:`trustmesh.graph.export` so the core builder never requires an
optional dependency. Nodes are identities and resources; edges are
:class:`~trustmesh.ir.edges.PermissionEdge` with full statement provenance.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from enum import StrEnum

from trustmesh.ir.edges import PermissionEdge


class NodeKind(StrEnum):
    IDENTITY = "identity"
    RESOURCE = "resource"


@dataclass(frozen=True)
class GraphNode:
    node_id: str
    kind: NodeKind
    label: str
    attrs: dict[str, str] = field(default_factory=dict)


@dataclass
class IdentityGraph:
    """Directed multigraph of identities and resources."""

    nodes: dict[str, GraphNode] = field(default_factory=dict)
    edges: list[PermissionEdge] = field(default_factory=list)
    _out: dict[str, list[int]] = field(default_factory=lambda: defaultdict(list))
    _in: dict[str, list[int]] = field(default_factory=lambda: defaultdict(list))

    def add_node(self, node: GraphNode) -> None:
        self.nodes.setdefault(node.node_id, node)

    def add_edge(self, edge: PermissionEdge) -> None:
        index = len(self.edges)
        self.edges.append(edge)
        self._out[edge.src].append(index)
        self._in[edge.dst].append(index)

    def out_edges(self, node_id: str) -> list[PermissionEdge]:
        return [self.edges[i] for i in self._out.get(node_id, ())]

    def in_edges(self, node_id: str) -> list[PermissionEdge]:
        return [self.edges[i] for i in self._in.get(node_id, ())]

    @property
    def node_count(self) -> int:
        return len(self.nodes)

    @property
    def edge_count(self) -> int:
        return len(self.edges)

    def identities(self) -> list[GraphNode]:
        return [n for n in self.nodes.values() if n.kind is NodeKind.IDENTITY]

    def resources(self) -> list[GraphNode]:
        return [n for n in self.nodes.values() if n.kind is NodeKind.RESOURCE]
