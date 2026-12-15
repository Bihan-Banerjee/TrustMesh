"""Camera, layout, and scene building."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from trustmesh.graph import build_graph, to_graphology
from trustmesh.ingest.fixture import load_environment
from trustmesh.reach.analyzer import analyze_graph
from trustmesh.render3d import layout as layout_module
from trustmesh.render3d.camera import Camera
from trustmesh.render3d.layout import (
    _repulsion_exact,
    _repulsion_grid,
    cache_dir,
    default_iterations,
    force_layout,
    layout_scene,
)
from trustmesh.render3d.scene import (
    RADIUS_EMPHASIS,
    build_scene,
    highlight_paths,
    scene_from_points,
)

STARTER = (
    Path(__file__).resolve().parents[2] / "scenarios" / "starter-org" / "environment.json"
)

angles = st.floats(-math.pi, math.pi, allow_nan=False)
pitches = st.floats(-1.4, 1.4, allow_nan=False)
coords = st.floats(-50, 50, allow_nan=False)


@pytest.fixture(scope="module")
def starter() -> tuple[dict[str, Any], Any]:
    env = load_environment(STARTER)
    graph = build_graph(env)
    return to_graphology(graph), analyze_graph(env, graph)


# --- camera ------------------------------------------------------------------


@settings(max_examples=60, deadline=None)
@given(yaw=angles, pitch=pitches, w=st.integers(20, 400), h=st.integers(20, 400))
def test_target_projects_to_the_center(yaw: float, pitch: float, w: int, h: int) -> None:
    camera = Camera(yaw=yaw, pitch=pitch, target=(1.0, -2.0, 3.0))
    proj = camera.project([camera.target], w, h)
    assert proj.visible[0]
    assert np.allclose(proj.xy[0], (w / 2, h / 2), atol=1e-6)
    assert proj.depth[0] == pytest.approx(camera.distance)


@settings(max_examples=60, deadline=None)
@given(
    yaw=angles,
    pitch=pitches,
    points=st.lists(st.tuples(coords, coords, coords), min_size=1, max_size=30),
)
def test_fit_keeps_every_point_in_view(
    yaw: float, pitch: float, points: list[tuple[float, float, float]]
) -> None:
    camera = Camera(yaw=yaw, pitch=pitch).fit(points)
    proj = camera.project(points, 200, 120)
    assert proj.visible.all()
    assert (proj.xy >= -1e-6).all()
    assert (proj.xy[:, 0] <= 200 + 1e-6).all()
    assert (proj.xy[:, 1] <= 120 + 1e-6).all()


@settings(max_examples=40, deadline=None)
@given(yaw=angles, pitch=pitches, d=st.floats(-10, 10), p=st.floats(-3, 3))
def test_orbit_keeps_pitch_in_range_and_yaw_wrapped(
    yaw: float, pitch: float, d: float, p: float
) -> None:
    camera = Camera(yaw=yaw, pitch=pitch).orbit(d, p)
    assert -1.45 <= camera.pitch <= 1.45
    assert -math.pi <= camera.yaw <= math.pi
    assert np.linalg.norm(camera.eye() - np.array(camera.target)) == pytest.approx(
        camera.distance
    )


def test_basis_is_orthonormal() -> None:
    right, up, forward = Camera(yaw=1.1, pitch=-0.4).basis()
    m = np.stack([right, up, forward])
    assert np.allclose(m @ m.T, np.eye(3), atol=1e-9)


def test_zoom_pan_and_focus() -> None:
    camera = Camera(distance=10.0)
    assert camera.zoom(0.5).distance == pytest.approx(5.0)
    assert camera.zoom(1e-9).distance == pytest.approx(0.3)
    assert camera.zoom(1e9).distance == pytest.approx(1e4)
    moved = camera.pan(0.1, 0.0)
    right, _, _ = camera.basis()
    assert np.allclose(np.array(moved.target), right * 1.0)
    assert camera.focus((1, 2, 3)).target == (1.0, 2.0, 3.0)


def test_points_behind_the_camera_are_not_visible() -> None:
    camera = Camera(yaw=0.0, pitch=0.0, distance=5.0)
    behind = camera.eye() * 2
    assert not camera.project([behind], 100, 100).visible[0]


def test_nearer_points_look_larger() -> None:
    camera = Camera(yaw=0.0, pitch=0.0)
    right, _, forward = camera.basis()
    near = camera.project([right * 1.0 - forward * 2], 200, 200)
    far = camera.project([right * 1.0 + forward * 2], 200, 200)
    assert abs(near.xy[0, 0] - 100) > abs(far.xy[0, 0] - 100)


# --- layout ------------------------------------------------------------------


def test_layout_is_deterministic_and_seeded() -> None:
    edges = np.array([[0, 1], [1, 2], [2, 3], [3, 0], [4, 5]], dtype=np.int32)
    a = force_layout(6, edges, seed=3, iterations=40)
    b = force_layout(6, edges, seed=3, iterations=40)
    c = force_layout(6, edges, seed=4, iterations=40)
    assert a.dtype == np.float32 and a.shape == (6, 3)
    assert np.array_equal(a, b)
    assert not np.array_equal(a, c)
    assert np.allclose(a.mean(axis=0), 0, atol=1e-4)


def test_layout_pulls_neighbours_closer_than_strangers() -> None:
    # Two triangles joined by nothing: within a triangle nodes sit closer.
    edges = np.array([[0, 1], [1, 2], [2, 0], [3, 4], [4, 5], [5, 3]], dtype=np.int32)
    pos = force_layout(6, edges, seed=7, iterations=160)
    near = np.linalg.norm(pos[0] - pos[1])
    far = np.linalg.norm(pos[0] - pos[4])
    assert near < far


@pytest.mark.parametrize("n", [0, 1, 2])
def test_tiny_layouts(n: int) -> None:
    pos = force_layout(n, np.zeros((0, 2), dtype=np.int32), seed=1, iterations=10)
    assert pos.shape == (n, 3)
    assert np.isfinite(pos).all()


def test_grid_repulsion_approximates_exact() -> None:
    rng = np.random.default_rng(0)
    pos = rng.normal(scale=6.0, size=(900, 3))
    exact = _repulsion_exact(pos)
    approx = _repulsion_grid(pos)
    cos = (exact * approx).sum(axis=1) / (
        np.linalg.norm(exact, axis=1) * np.linalg.norm(approx, axis=1) + 1e-12
    )
    assert np.median(cos) > 0.95


def test_large_layout_takes_the_grid_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(layout_module, "EXACT_LIMIT", 50)
    rng = np.random.default_rng(1)
    edges = rng.integers(0, 120, size=(200, 2)).astype(np.int32)
    pos = force_layout(120, edges, seed=2, iterations=20)
    assert np.isfinite(pos).all()


def test_default_iterations() -> None:
    assert default_iterations(10) > default_iterations(1000) > default_iterations(5000)


def test_layout_cache_round_trip(tmp_path: Path) -> None:
    scene = scene_from_points(
        [("a", (1, 1, 1)), ("b", (1, 1, 1)), ("c", (1, 1, 1))], [(0, 1, (1, 1, 1))]
    )
    layout_module._MEMORY.clear()
    first = layout_scene(scene, seed=5, iterations=20, cache=tmp_path)
    assert len(list(tmp_path.glob("*.npy"))) == 1
    layout_module._MEMORY.clear()
    second = layout_scene(scene, seed=5, iterations=20, cache=tmp_path)
    assert np.array_equal(first, second)
    # A corrupt file is recomputed, not trusted.
    next(tmp_path.glob("*.npy")).write_bytes(b"junk")
    layout_module._MEMORY.clear()
    assert np.array_equal(
        layout_scene(scene, seed=5, iterations=20, cache=tmp_path), first
    )


def test_cache_dir_honours_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("TRUSTMESH_CACHE_DIR", str(tmp_path))
    assert cache_dir() == tmp_path / "layouts"


# --- scene -------------------------------------------------------------------


def test_scene_from_starter(starter: tuple[dict[str, Any], Any]) -> None:
    graphology, result = starter
    paths = highlight_paths(result)
    scene = build_scene(graphology, paths)
    assert scene.keys == sorted(scene.keys)
    assert scene.node_count == len(graphology["nodes"])
    assert len(scene.paths) == len(result.escalation_paths)
    assert scene.focus.size > 0
    focus = set(scene.focus.tolist())
    for i in range(scene.node_count):
        assert (scene.node_emphasis[i] > 0) == (i in focus)
    big = scene.node_radius[scene.focus].max()
    assert big >= RADIUS_EMPHASIS * scene.node_radius.min() - 1e-6
    # Path edges carry a pulse window; others do not.
    on_path = scene.edge_step >= 0
    assert on_path.any()
    assert ((scene.edge_span > 0) == on_path).all()
    assert (scene.edge_src != scene.edge_dst).all()


def test_scene_structure_key_ignores_highlighting(
    starter: tuple[dict[str, Any], Any],
) -> None:
    graphology, result = starter
    plain = build_scene(graphology)
    lit = build_scene(graphology, highlight_paths(result))
    assert plain.structure_key() == lit.structure_key()
    assert plain.focus.size == 0


def test_highlight_one_finding(starter: tuple[dict[str, Any], Any]) -> None:
    _, result = starter
    first = result.escalation_paths[0]
    paths = highlight_paths(result, first.finding_id())
    assert [p.finding_id for p in paths] == [first.finding_id()]
    with pytest.raises(KeyError):
        highlight_paths(result, "tm-0000000000")


def test_large_graphs_are_tiled(starter: tuple[dict[str, Any], Any]) -> None:
    from trustmesh.ingest.generator import generate_environment

    env = generate_environment(300, seed=1)
    graph = build_graph(env)
    result = analyze_graph(env, graph)
    paths = highlight_paths(result)
    scene = build_scene(to_graphology(graph), paths, max_nodes=60)
    assert scene.node_count <= 60 + 40  # tiling keeps path nodes plus summaries
    assert scene.node_count < graph.node_count
    # Every node on a highlighted path survives the collapse.
    for path in scene.paths:
        for step in path.steps:
            scene.index_of(step.src)
            scene.index_of(step.dst)


# --- audit regressions (1.5.1) --------------------------------------------------------


def test_layout_lies_along_its_principal_axes() -> None:
    # A chain is long along x, so the default camera never looks down its length.
    edges = np.array([[i, i + 1] for i in range(7)], dtype=np.int32)
    pos = force_layout(8, edges, seed=3, iterations=120)
    spread = pos.std(axis=0)
    assert spread[0] >= spread[1] >= spread[2]
    two = force_layout(2, np.array([[0, 1]], dtype=np.int32), seed=1, iterations=40)
    assert np.allclose(two[:, 1:], 0, atol=1e-4)


@pytest.mark.parametrize("identities", [100, 300])
def test_framing_keeps_the_graph_in_view(identities: int) -> None:
    from trustmesh.ingest.generator import generate_environment
    from trustmesh.render3d.view import View

    env = generate_environment(identities, seed=1)
    graph = build_graph(env)
    scene = build_scene(to_graphology(graph), highlight_paths(analyze_graph(env, graph)))
    view = View.of(scene, cache=None)
    proj = view.camera.project(view.positions, 320, 200)
    xy = proj.xy[proj.visible]
    inside = (xy[:, 0] >= 0) & (xy[:, 0] < 320) & (xy[:, 1] >= 0) & (xy[:, 1] < 200)
    assert inside.mean() > 0.9
    # Every node on a highlighted path is in view.
    fxy = proj.xy[scene.focus]
    assert ((fxy >= 0) & (fxy <= [320, 200])).all()


def test_large_graphs_fill_the_node_budget() -> None:
    from trustmesh.ingest.generator import generate_environment

    env = generate_environment(300, seed=1)
    graph = build_graph(env)
    paths = highlight_paths(analyze_graph(env, graph))
    scene = build_scene(to_graphology(graph), paths, max_nodes=120)
    real = [k for k in scene.keys if not k.startswith("summary:")]
    assert len(real) == 120
    assert scene.meta["collapsed"] == graph.node_count - 120
