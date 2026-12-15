"""Turn a graph and its findings into flat arrays the renderer draws.

The scene is built from the graphology export (the same shape the web console
loads), so a large graph can first be bounded by :func:`trustmesh.graph.tiling.tile_graph`:
the nodes on attack paths and their neighbors are kept, and the rest collapse into
"+N roles@account" super-nodes, exactly as the web console shows them.

Node order is sorted by key, so a given seed always lays out the same picture.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import numpy.typing as npt

from trustmesh.render3d import palette

FloatArray = npt.NDArray[np.float32]
IntArray = npt.NDArray[np.int32]
BoolArray = npt.NDArray[np.bool_]

# Node radius in world units (the layout spreads nodes about 1 unit apart).
RADIUS_IDENTITY = 0.11
RADIUS_RESOURCE = 0.09
RADIUS_SUMMARY = 0.16
RADIUS_EMPHASIS = 1.45  # multiplier for nodes on an attack path


@dataclass(frozen=True)
class PathStep:
    """One edge of a highlighted attack path, as source and target node keys."""

    src: str
    dst: str
    verb: str


@dataclass(frozen=True)
class HighlightPath:
    """An attack path to emphasize: its finding id, and its edges in order."""

    finding_id: str
    source: str
    target: str
    steps: tuple[PathStep, ...]


@dataclass
class Scene:
    """Everything the renderer needs, as arrays indexed by node and edge."""

    keys: list[str]
    labels: list[str]
    node_color: FloatArray  # (n, 3), 0-255
    node_radius: FloatArray  # (n,)
    node_emphasis: BoolArray  # (n,) on a highlighted path
    edge_src: IntArray  # (m,)
    edge_dst: IntArray  # (m,)
    edge_color: FloatArray  # (m, 3)
    edge_emphasis: BoolArray  # (m,) on a highlighted path
    edge_conditional: BoolArray  # (m,) depends on an unproven condition
    edge_step: FloatArray  # (m,) where the edge starts along its path, in [0, 1), or -1
    edge_span: FloatArray  # (m,) the share of its path the edge covers (0 if none)
    focus: IntArray  # node indices of the highlighted paths (camera focus)
    paths: list[HighlightPath] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def node_count(self) -> int:
        return len(self.keys)

    @property
    def edge_count(self) -> int:
        return int(self.edge_src.shape[0])

    def index_of(self, key: str) -> int:
        return self.keys.index(key)

    def structure_key(self) -> str:
        """Identifies the graph shape, for caching its layout."""

        import hashlib

        digest = hashlib.sha256()
        for key in self.keys:
            digest.update(key.encode("utf-8"))
            digest.update(b"\0")
        digest.update(self.edge_src.tobytes())
        digest.update(self.edge_dst.tobytes())
        return digest.hexdigest()[:32]


def highlight_paths(result: Any, finding_id: str | None = None) -> list[HighlightPath]:
    """The attack paths of an analysis result to emphasize.

    With ``finding_id``, only that finding; a finding id that does not exist raises
    :class:`KeyError` so the CLI can say which ids there are.
    """

    chosen = []
    for path in result.escalation_paths:
        fid = path.finding_id()
        if finding_id is not None and fid != finding_id:
            continue
        steps = tuple(PathStep(e.src, e.dst, e.verb.value) for e in path.edges)
        chosen.append(HighlightPath(fid, path.source_id, path.target_id, steps))
    if finding_id is not None and not chosen:
        raise KeyError(finding_id)
    return chosen


def _node_color(attrs: dict[str, Any]) -> palette.RGB:
    kind = attrs.get("kind")
    if kind == "summary":
        return palette.DEFAULT_NODE
    if kind == "resource":
        return palette.SENSITIVITY_COLORS.get(
            str(attrs.get("sensitivity", "none")), palette.DEFAULT_NODE
        )
    if attrs.get("external") == "true":
        return palette.EXTERNAL
    return palette.IDENTITY_COLORS.get(str(attrs.get("type", "")), palette.DEFAULT_NODE)


def _node_radius(attrs: dict[str, Any]) -> float:
    kind = attrs.get("kind")
    if kind == "summary":
        count = int(attrs.get("count", 1) or 1)
        return RADIUS_SUMMARY * min(2.0, 1.0 + math.log10(max(count, 1)) / 2)
    return RADIUS_RESOURCE if kind == "resource" else RADIUS_IDENTITY


def _keep(
    graphology: dict[str, Any], paths: Sequence[HighlightPath], budget: int
) -> set[str]:
    """Which nodes to show when the graph is over budget.

    First every node on a highlighted path, then the graph around them in
    breadth-first order, then the best-connected remaining nodes, until the budget
    is used. Everything else collapses into grouped super-nodes.
    """

    keys = sorted(str(n["key"]) for n in graphology["nodes"])
    adjacency: dict[str, set[str]] = {k: set() for k in keys}
    for edge in graphology["edges"]:
        src, dst = str(edge["source"]), str(edge["target"])
        if src in adjacency and dst in adjacency:
            adjacency[src].add(dst)
            adjacency[dst].add(src)
    order: list[str] = []
    seen: set[str] = set()
    seeds = sorted(
        {k for p in paths for s in p.steps for k in (s.src, s.dst)}
        | {k for p in paths for k in (p.source, p.target)}
    )
    queue = [k for k in seeds if k in adjacency]
    seen.update(queue)
    while queue and len(order) < budget:
        key = queue.pop(0)
        order.append(key)
        for neighbor in sorted(adjacency[key]):
            if neighbor not in seen:
                seen.add(neighbor)
                queue.append(neighbor)
    if len(order) < budget:
        rest = sorted(
            (k for k in keys if k not in seen), key=lambda k: (-len(adjacency[k]), k)
        )
        order.extend(rest[: budget - len(order)])
    return set(order[:budget])


def build_scene(
    graphology: dict[str, Any],
    paths: Sequence[HighlightPath] = (),
    *,
    max_nodes: int | None = None,
) -> Scene:
    """Build a scene from a graphology export, emphasizing ``paths``.

    With ``max_nodes``, a larger graph is first bounded by the tiler: path nodes and
    their neighbors stay, the rest collapse into super-nodes.
    """

    meta: dict[str, Any] = {}
    if max_nodes is not None and len(graphology["nodes"]) > max_nodes:
        from trustmesh.graph.tiling import tile_graph

        graphology = tile_graph(
            graphology, limit=max_nodes, priority=_keep(graphology, paths, max_nodes)
        )
        meta = dict(graphology.get("meta", {}))

    nodes = sorted(graphology["nodes"], key=lambda n: str(n["key"]))
    keys = [str(n["key"]) for n in nodes]
    index = {key: i for i, key in enumerate(keys)}
    attrs = [n.get("attributes", {}) for n in nodes]

    path_nodes = {k for p in paths for s in p.steps for k in (s.src, s.dst)}
    targets = {p.target for p in paths}
    sources = {p.source for p in paths}

    colors = np.array([_node_color(a) for a in attrs], dtype=np.float32).reshape(-1, 3)
    for key in targets:
        if key in index:
            colors[index[key]] = palette.ADMIN_TARGET
    for key in sources:
        if key in index:
            colors[index[key]] = palette.PATH_SOURCE
    radius = np.array([_node_radius(a) for a in attrs], dtype=np.float32)
    emphasis = np.array([k in path_nodes for k in keys], dtype=np.bool_)
    radius[emphasis] *= RADIUS_EMPHASIS

    # Where each path edge sits along its path, for the travelling pulse.
    step_of: dict[tuple[str, str, str], tuple[float, float]] = {}
    for p in paths:
        span = 1.0 / max(len(p.steps), 1)
        for i, s in enumerate(p.steps):
            step_of.setdefault((s.src, s.dst, s.verb), (i * span, span))

    seen: set[tuple[int, int, str]] = set()
    src: list[int] = []
    dst: list[int] = []
    edge_colors: list[palette.RGB] = []
    edge_emph: list[bool] = []
    conditional: list[bool] = []
    steps: list[float] = []
    spans: list[float] = []
    for edge in sorted(
        graphology["edges"], key=lambda e: (str(e["source"]), str(e["target"]))
    ):
        a, b = index.get(str(edge["source"])), index.get(str(edge["target"]))
        if a is None or b is None or a == b:
            continue
        edge_attrs = edge.get("attributes", {})
        verb = str(edge_attrs.get("verb", ""))
        if (a, b, verb) in seen:
            continue
        seen.add((a, b, verb))
        src.append(a)
        dst.append(b)
        edge_colors.append(palette.EDGE_COLORS.get(verb, palette.DEFAULT_EDGE))
        step = step_of.get((keys[a], keys[b], verb))
        edge_emph.append(step is not None)
        steps.append(-1.0 if step is None else step[0])
        spans.append(0.0 if step is None else step[1])
        conditional.append(edge_attrs.get("confidence") == "conditional")

    focus = np.array(sorted(index[k] for k in path_nodes if k in index), dtype=np.int32)
    meta.setdefault("total_nodes", len(keys))
    return Scene(
        keys=keys,
        labels=[str(a.get("label") or k) for a, k in zip(attrs, keys, strict=True)],
        node_color=colors,
        node_radius=radius,
        node_emphasis=emphasis,
        edge_src=np.array(src, dtype=np.int32),
        edge_dst=np.array(dst, dtype=np.int32),
        edge_color=np.array(edge_colors, dtype=np.float32).reshape(-1, 3),
        edge_emphasis=np.array(edge_emph, dtype=np.bool_),
        edge_conditional=np.array(conditional, dtype=np.bool_),
        edge_step=np.array(steps, dtype=np.float32),
        edge_span=np.array(spans, dtype=np.float32),
        focus=focus,
        paths=list(paths),
        meta=meta,
    )


def scene_from_points(
    points: Iterable[tuple[str, palette.RGB]],
    edges: Iterable[tuple[int, int, palette.RGB]] = (),
    *,
    radius: float = RADIUS_IDENTITY,
) -> Scene:
    """A minimal scene from explicit nodes and edges (for tests and examples)."""

    nodes = list(points)
    edge_list = list(edges)
    n, m = len(nodes), len(edge_list)
    return Scene(
        keys=[k for k, _ in nodes],
        labels=[k for k, _ in nodes],
        node_color=np.array([c for _, c in nodes], dtype=np.float32).reshape(n, 3),
        node_radius=np.full(n, radius, dtype=np.float32),
        node_emphasis=np.zeros(n, dtype=np.bool_),
        edge_src=np.array([a for a, _, _ in edge_list], dtype=np.int32),
        edge_dst=np.array([b for _, b, _ in edge_list], dtype=np.int32),
        edge_color=np.array([c for _, _, c in edge_list], dtype=np.float32).reshape(m, 3),
        edge_emphasis=np.zeros(m, dtype=np.bool_),
        edge_conditional=np.zeros(m, dtype=np.bool_),
        edge_step=np.full(m, -1.0, dtype=np.float32),
        edge_span=np.zeros(m, dtype=np.float32),
        focus=np.zeros(0, dtype=np.int32),
    )
