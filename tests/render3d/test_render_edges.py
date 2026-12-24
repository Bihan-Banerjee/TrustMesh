"""Edge cases of the 3D layout, rasterizer and terminal detection."""

from __future__ import annotations

import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import numpy as np
import pytest

from trustmesh.render3d import detect, layout
from trustmesh.render3d.camera import Camera
from trustmesh.render3d.raster import render_frame
from trustmesh.render3d.scene import scene_from_points

RED, BLUE = (255, 56, 72), (92, 172, 255)


# -- layout -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("platform", "env", "expected"),
    [
        ("win32", {"LOCALAPPDATA": "C:/Local"}, Path("C:/Local/trustmesh/cache/layouts")),
        ("darwin", {}, Path.home() / "Library" / "Caches" / "trustmesh" / "layouts"),
        ("linux", {"XDG_CACHE_HOME": "/xdg"}, Path("/xdg/trustmesh/layouts")),
        ("linux", {}, Path.home() / ".cache" / "trustmesh" / "layouts"),
    ],
)
def test_the_cache_follows_each_platform(
    monkeypatch: pytest.MonkeyPatch, platform: str, env: dict[str, str], expected: Path
) -> None:
    for name in ("TRUSTMESH_CACHE_DIR", "LOCALAPPDATA", "XDG_CACHE_HOME"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(layout, "sys", SimpleNamespace(platform=platform))
    assert layout.cache_dir() == expected


def test_an_unwritable_cache_is_not_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(layout, "_MEMORY", {})
    blocker = tmp_path / "file"
    blocker.write_text("not a directory", "utf-8")
    scene = scene_from_points([("a", RED), ("b", BLUE)], [(0, 1, BLUE)])
    positions = layout.layout_scene(scene, iterations=5, cache=blocker)
    assert positions.shape == (2, 3)


def test_the_memory_cache_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(layout, "_MEMORY", {})
    monkeypatch.setattr(layout, "_MEMORY_LIMIT", 1)
    one = np.zeros((1, 3), dtype=np.float32)
    layout._remember("first", one)
    layout._remember("second", one)
    assert list(layout._MEMORY) == ["second"]


def test_one_point_has_no_axes_and_far_clusters_push_only_themselves() -> None:
    single = np.array([[1.0, 2.0, 3.0]])
    assert layout._principal_axes(single) is single
    rng = np.random.default_rng(3)
    near = rng.normal(0.0, 0.01, size=(100, 3))
    far = rng.normal(10.0, 0.01, size=(100, 3))
    force = layout._repulsion_grid(np.vstack([near, far]))
    assert force.shape == (200, 3)
    assert np.isfinite(force).all()


# -- rasterizer ---------------------------------------------------------------------


def _scene(n: int = 2, edges: tuple[tuple[int, int], ...] = ((0, 1),)) -> Any:
    return scene_from_points(
        [(f"n{i}", RED) for i in range(n)], [(a, b, BLUE) for a, b in edges]
    )


def test_a_camera_facing_away_draws_nothing() -> None:
    camera = Camera(distance=2.0)
    behind = np.tile(camera.eye() * 3.0, (2, 1)).astype(np.float32)
    frame = render_frame(_scene(), behind, camera, 20, 10)
    assert not frame.coverage.any()


def test_edges_to_hidden_nodes_and_scenes_off_screen() -> None:
    camera = Camera(distance=2.0)
    positions = np.array([[0.0, 0.0, 0.0], camera.eye() * 3.0], dtype=np.float32)
    frame = render_frame(_scene(), positions, camera, 20, 10, labels="all")
    assert frame.coverage.any()  # the visible node is drawn, its edge is not
    assert [label.text for label in frame.labels] == ["n0"]
    off = np.array([[0.0, 0.0, 0.0], [0.05, 0.0, 0.0]], dtype=np.float32)
    aside = Camera(distance=2.0, target=(40.0, 0.0, 0.0))
    # Looking past the graph: nodes and edge are in front but off screen.
    frame = render_frame(_scene(), off, aside.orbit(dyaw=0.0), 20, 10)
    assert not frame.coverage.any()


def test_a_focused_node_is_labelled_without_other_labels() -> None:
    positions = np.array([[0.0, 0.0, 0.0], [0.5, 0.0, 0.0]], dtype=np.float32)
    camera = Camera().fit(positions)
    frame = render_frame(_scene(), positions, camera, 40, 20, labels="none", focus=1)
    assert [(label.text, label.focus) for label in frame.labels] == [("n1", True)]


# -- terminal detection -------------------------------------------------------------


def test_other_platforms_default_to_256_colors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(detect, "sys", SimpleNamespace(platform="linux"))
    assert detect.color_mode({"TERM": "xterm"}, interactive=True) == "256"


def test_windows_consoles_default_to_truecolor(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(detect, "sys", SimpleNamespace(platform="win32"))
    assert detect.color_mode({"TERM": "xterm"}, interactive=True) == "truecolor"


def test_probing_needs_an_interactive_posix_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stdin = SimpleNamespace(isatty=lambda: False)
    monkeypatch.setattr(detect, "sys", SimpleNamespace(platform="linux", stdin=stdin))
    assert detect._probe_safely(None) == detect.ProbeResult()
    stdin.isatty = lambda: True
    monkeypatch.setattr(
        detect, "_posix_probe", lambda timeout: detect.ProbeResult(kitty=True)
    )
    assert detect._probe_safely(None).kitty

    def broken(timeout: float) -> detect.ProbeResult:
        raise OSError("no tty")

    monkeypatch.setattr(detect, "_posix_probe", broken)
    assert detect._probe_safely(None) == detect.ProbeResult()


def test_the_posix_probe_restores_the_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Any] = []
    written: list[str] = []
    replies = [b"\x1b_Gi=31;OK\x1b\\", b"\x1b[?62;4c"]

    termios = ModuleType("termios")
    termios.TCSADRAIN = 1  # type: ignore[attr-defined]
    termios.tcgetattr = lambda fd: ["saved"]  # type: ignore[attr-defined]
    termios.tcsetattr = lambda fd, when, attrs: calls.append(("restore", attrs))  # type: ignore[attr-defined]
    tty = ModuleType("tty")
    tty.setcbreak = lambda fd: calls.append("cbreak")  # type: ignore[attr-defined]
    select = ModuleType("select")
    select.select = lambda r, w, x, timeout: (r if replies else [], [], [])  # type: ignore[attr-defined]
    for name, module in (("termios", termios), ("tty", tty), ("select", select)):
        monkeypatch.setitem(sys.modules, name, module)
    stdout = SimpleNamespace(write=written.append, flush=lambda: None)
    monkeypatch.setattr(
        detect,
        "sys",
        SimpleNamespace(
            platform="linux", stdin=SimpleNamespace(fileno=lambda: 0), stdout=stdout
        ),
    )
    monkeypatch.setattr(detect.os, "read", lambda fd, size: replies.pop(0))
    result = detect._posix_probe(0.5)
    assert result.kitty and result.answered
    assert calls == ["cbreak", ("restore", ["saved"])]
    assert written  # the queries went to the terminal
    monkeypatch.setattr(detect, "sys", SimpleNamespace(platform="win32"))
    assert detect._posix_probe(0.1) == detect.ProbeResult()


def test_the_probe_stops_when_nothing_arrives_in_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name, attrs in (
        (
            "termios",
            {"TCSADRAIN": 1, "tcgetattr": lambda fd: [], "tcsetattr": lambda *a: None},
        ),
        ("tty", {"setcbreak": lambda fd: None}),
        ("select", {"select": lambda r, w, x, timeout: ([], [], [])}),
    ):
        module = ModuleType(name)
        for key, value in attrs.items():
            setattr(module, key, value)
        monkeypatch.setitem(sys.modules, name, module)
    stdout = SimpleNamespace(write=lambda text: None, flush=lambda: None)
    monkeypatch.setattr(
        detect,
        "sys",
        SimpleNamespace(
            platform="linux", stdin=SimpleNamespace(fileno=lambda: 0), stdout=stdout
        ),
    )
    assert not detect._posix_probe(0.5).answered  # select reports nothing ready
    assert not detect._posix_probe(0.0).answered  # no time left at all


# -- backends, camera, view and scene selection --------------------------------------


def test_empty_frames_and_labels_outside_the_grid() -> None:
    from trustmesh.render3d import backends
    from trustmesh.render3d.raster import FrameBuffer, Label

    fb = FrameBuffer.empty(8, 8)
    grid = backends.ascii_grid(fb)
    assert grid.fg is not None and not grid.fg.any()
    fb.labels = [
        Label(x=0.0, y=999.0, text="below", depth=1.0),
        Label(x=-4.0, y=0.0, text="left", depth=1.0),
    ]
    bare = backends.Grid(grid.chars.copy(), None, None, grid.rows, grid.cols)
    out = backends.overlay_labels(bare, fb, 2, 4, ascii_only=True)
    assert "".join(out.chars[0]).startswith("ft")  # "le" fell off the left edge
    assert out.fg is None


def test_fitting_nothing_and_a_degenerate_cloud() -> None:
    from trustmesh.render3d.view import View

    camera = Camera()
    assert camera.fit(np.zeros((0, 3))) is camera
    empty = View(scene_from_points([]), np.zeros((0, 3), dtype=np.float32))
    assert empty.framing(camera) is camera
    points = [(f"n{i}", RED) for i in range(12)]
    same = View(scene_from_points(points), np.zeros((12, 3), dtype=np.float32))
    assert same.framing().distance > 0


def test_the_budget_fills_with_the_best_connected_nodes() -> None:
    from trustmesh.render3d.scene import HighlightPath, PathStep, _keep, build_scene

    graphology = {
        "nodes": [{"key": k, "attributes": {}} for k in ("a", "b", "c", "d", "lonely")],
        "edges": [
            {"source": "a", "target": "b"},
            {"source": "c", "target": "d"},
            {"source": "c", "target": "ghost"},
        ],
    }
    path = HighlightPath("f", "a", "b", (PathStep("a", "b", "can-assume"),))
    assert _keep(graphology, [path], 3) == {"a", "b", "c"}
    missing = HighlightPath("g", "nowhere", "elsewhere", ())
    scene = build_scene(graphology, [missing])
    assert scene.node_count == 5
