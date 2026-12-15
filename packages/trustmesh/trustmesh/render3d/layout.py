"""Deterministic 3D force-directed layout (Fruchterman-Reingold, in numpy).

Connected nodes pull together, every pair pushes apart, and a weak pull toward the
origin keeps separate components in view. The ideal spacing is one world unit.

- Up to :data:`EXACT_LIMIT` nodes, repulsion is computed exactly for every pair
  (in chunks, so memory stays bounded).
- Above it, repulsion uses a grid approximation, a one-level Barnes-Hut: nodes in
  the same or a neighboring grid cell repel exactly, and every farther cell acts
  through its centroid, weighted by how many nodes it holds.

The same graph, seed, and iteration count always give the same positions. Layouts
are cached in memory, and on disk when a cache directory is given, keyed by the
graph's structure.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import numpy as np
import numpy.typing as npt

from trustmesh.render3d.scene import Scene

FloatArray = npt.NDArray[np.float64]
Positions = npt.NDArray[np.float32]

EXACT_LIMIT = 1500
# Part of the cache key: bump it when the layout algorithm changes.
LAYOUT_VERSION = 2
# Pull toward the origin. Two components of n nodes settle about sqrt(2n / GRAVITY)
# apart, so separate pieces of a small graph stay a few units from each other.
GRAVITY = 0.35
_CHUNK = 512
_MEMORY: dict[str, Positions] = {}
_MEMORY_LIMIT = 16


def default_iterations(n: int) -> int:
    """Fewer passes for big graphs; they are dominated by repulsion cost."""

    if n <= 200:
        return 160
    if n <= EXACT_LIMIT:
        return 110
    return 70


def cache_dir() -> Path:
    """Where layouts are cached on disk: TRUSTMESH_CACHE_DIR, or the user cache."""

    override = os.environ.get("TRUSTMESH_CACHE_DIR")
    if override:
        return Path(override) / "layouts"
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / "trustmesh" / "cache" / "layouts"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "trustmesh" / "layouts"
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return base / "trustmesh" / "layouts"


def layout_scene(
    scene: Scene,
    *,
    seed: int = 7,
    iterations: int | None = None,
    cache: Path | None = None,
) -> Positions:
    """Positions (n, 3) for the scene's nodes, from the cache when possible."""

    n = scene.node_count
    iterations = default_iterations(n) if iterations is None else iterations
    key = f"{scene.structure_key()}-s{seed}-i{iterations}-v{LAYOUT_VERSION}"
    hit = _MEMORY.get(key)
    if hit is not None:
        return hit.copy()
    path = cache / f"{key}.npy" if cache is not None else None
    if path is not None and path.is_file():
        try:
            loaded = np.load(path, allow_pickle=False)
        except (OSError, ValueError):
            loaded = None
        if loaded is not None and loaded.shape == (n, 3):
            positions: Positions = loaded.astype(np.float32)
            _remember(key, positions)
            return positions.copy()

    edges = (
        np.stack([scene.edge_src, scene.edge_dst], axis=1) if scene.edge_count else None
    )
    positions = force_layout(n, edges, seed=seed, iterations=iterations)
    _remember(key, positions)
    if path is not None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp.npy")
            np.save(tmp, positions, allow_pickle=False)
            tmp.replace(path)
        except OSError:
            pass  # a read-only cache is not an error
    return positions.copy()


def _remember(key: str, positions: Positions) -> None:
    if len(_MEMORY) >= _MEMORY_LIMIT:
        _MEMORY.pop(next(iter(_MEMORY)))
    _MEMORY[key] = positions.copy()


def force_layout(
    n: int,
    edges: npt.NDArray[np.int32] | None,
    *,
    seed: int = 7,
    iterations: int = 120,
) -> Positions:
    """Lay out ``n`` nodes with ``edges`` (an (m, 2) index array) in 3D."""

    if n == 0:
        return np.zeros((0, 3), dtype=np.float32)
    if n == 1:
        return np.zeros((1, 3), dtype=np.float32)
    rng = np.random.default_rng(seed)
    spread = max(1.0, n ** (1 / 3))
    pos: FloatArray = rng.normal(scale=spread, size=(n, 3))

    pairs = _unique_pairs(edges)
    t0 = spread * 0.6
    for step in range(iterations):
        temperature = t0 * (1.0 - step / iterations) + 0.01
        disp = _repulsion(pos)
        if pairs.size:
            delta = pos[pairs[:, 0]] - pos[pairs[:, 1]]
            dist = np.linalg.norm(delta, axis=1, keepdims=True)
            pull = delta * dist  # d^2 / k along the edge, with k = 1
            np.subtract.at(disp, pairs[:, 0], pull)
            np.add.at(disp, pairs[:, 1], pull)
        disp -= pos * GRAVITY  # keep components together
        length = np.linalg.norm(disp, axis=1, keepdims=True)
        pos += disp / np.maximum(length, 1e-9) * np.minimum(length, temperature)

    pos -= pos.mean(axis=0)
    return _principal_axes(pos).astype(np.float32)


def _principal_axes(pos: FloatArray) -> FloatArray:
    """Rotate so the widest spread runs along x, the next along y, the least along z.

    The default camera looks mostly down the z axis, so a graph is seen from its
    broad side: a chain or a flat cluster is never viewed end-on. Each axis is
    signed so the farthest point lies on its positive side, which keeps the result
    deterministic.
    """

    if len(pos) < 2:
        return pos
    _, _, vt = np.linalg.svd(pos, full_matrices=False)
    rotated: FloatArray = pos @ vt.T
    if rotated.shape[1] < 3:
        rotated = np.pad(rotated, ((0, 0), (0, 3 - rotated.shape[1])))
    for axis in range(3):
        column = rotated[:, axis]
        if abs(column.min()) > abs(column.max()):
            rotated[:, axis] = -column
    return rotated


def _unique_pairs(edges: npt.NDArray[np.int32] | None) -> npt.NDArray[np.int64]:
    if edges is None or len(edges) == 0:
        return np.zeros((0, 2), dtype=np.int64)
    e = np.sort(np.asarray(edges, dtype=np.int64), axis=1)
    e = e[e[:, 0] != e[:, 1]]
    return np.unique(e, axis=0)


def _repulsion(pos: FloatArray) -> FloatArray:
    if len(pos) <= EXACT_LIMIT:
        return _repulsion_exact(pos)
    return _repulsion_grid(pos)


def _pairwise_push(a: FloatArray, b: FloatArray, same: bool) -> FloatArray:
    """Sum over ``b`` of k^2 / d along (a - b), for each point of ``a``."""

    delta = a[:, None, :] - b[None, :, :]
    dist2 = np.einsum("ijk,ijk->ij", delta, delta)
    if same:
        np.fill_diagonal(dist2, np.inf)
    dist2 = np.maximum(dist2, 1e-4)
    force: npt.NDArray[np.float64] = np.einsum("ijk,ij->ik", delta, 1.0 / dist2)
    return force


def _repulsion_exact(pos: FloatArray) -> FloatArray:
    out = np.zeros_like(pos)
    for start in range(0, len(pos), _CHUNK):
        block = pos[start : start + _CHUNK]
        delta = block[:, None, :] - pos[None, :, :]
        dist2 = np.einsum("ijk,ijk->ij", delta, delta)
        rows = np.arange(len(block))
        dist2[rows, rows + start] = np.inf
        dist2 = np.maximum(dist2, 1e-4)
        out[start : start + _CHUNK] = np.einsum("ijk,ij->ik", delta, 1.0 / dist2)
    return out


def _repulsion_grid(pos: FloatArray) -> FloatArray:
    n = len(pos)
    side = max(2, round((n / 8) ** (1 / 3)))
    low = pos.min(axis=0)
    span = np.maximum(pos.max(axis=0) - low, 1e-9)
    cell3 = np.minimum((((pos - low) / span) * side).astype(np.int64), side - 1)
    cell = (cell3[:, 0] * side + cell3[:, 1]) * side + cell3[:, 2]

    ncells = side**3
    counts = np.bincount(cell, minlength=ncells).astype(np.float64)
    sums = np.zeros((ncells, 3))
    np.add.at(sums, cell, pos)
    occupied = np.nonzero(counts)[0]
    centroid = sums[occupied] / counts[occupied, None]
    occupied3 = np.stack(
        [occupied // (side * side), (occupied // side) % side, occupied % side], axis=1
    )

    out = np.zeros_like(pos)
    order = np.argsort(cell, kind="stable")
    bounds = np.searchsorted(cell[order], occupied)
    ends = np.append(bounds[1:], n)
    for ci, (start, end) in enumerate(zip(bounds, ends, strict=True)):
        members = order[start:end]
        here = occupied3[ci]
        near = np.all(np.abs(occupied3 - here) <= 1, axis=1)
        # Exact within the neighborhood.
        near_cells = occupied[near]
        near_members = np.concatenate(
            [order[s:e] for s, e in zip(bounds[near], ends[near], strict=True)]
        )
        same = len(near_cells) == 1
        if same:
            out[members] += _pairwise_push(pos[members], pos[members], True)
        else:
            push = pos[members][:, None, :] - pos[near_members][None, :, :]
            dist2 = np.einsum("ijk,ijk->ij", push, push)
            dist2[members[:, None] == near_members[None, :]] = np.inf
            dist2 = np.maximum(dist2, 1e-4)
            out[members] += np.einsum("ijk,ij->ik", push, 1.0 / dist2)
        # Far cells through their centroids, weighted by count.
        far = ~near
        if far.any():
            delta = pos[members][:, None, :] - centroid[far][None, :, :]
            dist2 = np.maximum(np.einsum("ijk,ijk->ij", delta, delta), 1e-4)
            out[members] += np.einsum("ijk,ij->ik", delta, counts[occupied[far]] / dist2)
    return out
