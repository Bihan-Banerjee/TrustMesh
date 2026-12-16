"""A Textual widget that shows a render3d view with a character backend.

Pixel protocols (Kitty, iTerm2, Sixel) write escape sequences straight to the
terminal, which a Textual screen redraw would overwrite, so the TUI uses the
halfblock or braille backends; ``trustmesh graph render`` keeps the pixel ones.
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Any, ClassVar

import numpy as np
from rich.text import Text
from textual import events
from textual.binding import BindingType
from textual.reactive import reactive
from textual.widget import Widget

from trustmesh.render3d.scene import HighlightPath, PathStep, build_scene
from trustmesh.render3d.view import View

if TYPE_CHECKING:
    from trustmesh.views import Finding, ReportView

TUI_RENDERERS = ("halfblock", "braille", "ascii")
ORBIT_STEP = 0.18
DRAG_RADIANS_PER_CELL = 0.035


def highlights(findings: list[Finding]) -> list[HighlightPath]:
    return [
        HighlightPath(
            f.id,
            f.source,
            f.target,
            tuple(PathStep(s.src, s.dst, s.verb) for s in f.steps),
        )
        for f in findings
    ]


def make_view(
    report: ReportView, findings: list[Finding] | None = None, max_nodes: int = 400
) -> View:
    """A view of the report's graph with ``findings`` (default: all) emphasized."""

    chosen = report.findings if findings is None else findings
    scene = build_scene(report.raw["graph"], highlights(chosen), max_nodes=max_nodes)
    view = View.of(scene, labels="path")
    if findings is not None:
        # A replay of chosen paths: aim at their nodes, not the whole graph.
        keys = {k for f in chosen for s in f.steps for k in (s.src, s.dst)}
        index = [i for i, key in enumerate(scene.keys) if key in keys]
        if index:
            points = np.asarray(view.positions, dtype=np.float64)[index]
            view.camera = view.camera.fit(points, margin=1.6)
    return view


class GraphCanvas(Widget, can_focus=True):
    """Orbit with the arrow keys or a mouse drag, zoom with + and -."""

    DEFAULT_CSS = """
    GraphCanvas { width: 1fr; height: 1fr; background: #05070d; }
    GraphCanvas:focus { background: #070b14; }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        ("left", "orbit(-1, 0)", "Orbit"),
        ("right", "orbit(1, 0)", "Orbit"),
        ("up", "orbit(0, 1)", "Tilt"),
        ("down", "orbit(0, -1)", "Tilt"),
        ("plus,equals_sign", "zoom(0.85)", "Zoom in"),
        ("minus", "zoom(1.18)", "Zoom out"),
        ("r", "reset", "Reset view"),
    ]

    frame_time: reactive[float] = reactive(0.0)

    def __init__(
        self,
        view: View | None = None,
        *,
        renderer: str = "halfblock",
        color: str = "truecolor",
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.view = view
        self.renderer = renderer if renderer in TUI_RENDERERS else "halfblock"
        self.color = color
        self._drag: tuple[int, int] | None = None
        self._cache: tuple[Any, Text] | None = None

    # -- state ----------------------------------------------------------------

    def set_view(self, view: View | None) -> None:
        self.view = view
        self._cache = None
        self.refresh()

    def _changed(self) -> None:
        self._cache = None
        self.refresh()

    def action_orbit(self, dx: float, dy: float) -> None:
        if self.view is not None:
            self.view.camera = self.view.camera.orbit(dx * ORBIT_STEP, dy * ORBIT_STEP)
            self._changed()

    def action_zoom(self, factor: float) -> None:
        if self.view is not None:
            self.view.camera = self.view.camera.zoom(factor)
            self._changed()

    def action_reset(self) -> None:
        if self.view is not None:
            self.view.focus = None
            self.view.camera = self.view.framing()
            self._changed()

    def focus_node(self, key: str) -> bool:
        """Center the camera on the node ``key`` and label it. False if not shown."""

        if self.view is None or key not in self.view.scene.keys:
            return False
        index = self.view.scene.keys.index(key)
        x, y, z = (float(v) for v in np.asarray(self.view.positions)[index])
        target = (x, y, z)
        self.view.focus = index
        self.view.camera = dataclasses.replace(
            self.view.camera,
            target=target,
            distance=max(1.5, self.view.camera.distance * 0.6),
        )
        self._changed()
        return True

    def watch_frame_time(self) -> None:
        self._changed()

    # -- mouse ----------------------------------------------------------------

    def on_mouse_down(self, event: events.MouseDown) -> None:
        self._drag = (event.screen_x, event.screen_y)
        self.capture_mouse()

    def on_mouse_up(self, event: events.MouseUp) -> None:
        self._drag = None
        self.release_mouse()

    def on_mouse_move(self, event: events.MouseMove) -> None:
        if self._drag is None or self.view is None:
            return
        dx, dy = event.screen_x - self._drag[0], event.screen_y - self._drag[1]
        self._drag = (event.screen_x, event.screen_y)
        if dx or dy:
            self.view.camera = self.view.camera.orbit(
                dx * DRAG_RADIANS_PER_CELL, -dy * DRAG_RADIANS_PER_CELL * 2
            )
            self._changed()

    def on_mouse_scroll_up(self, event: events.MouseScrollUp) -> None:
        self.action_zoom(0.9)

    def on_mouse_scroll_down(self, event: events.MouseScrollDown) -> None:
        self.action_zoom(1.1)

    def on_resize(self, event: events.Resize) -> None:
        self._cache = None

    # -- drawing --------------------------------------------------------------

    def render(self) -> Text:
        cols, rows = self.size.width, self.size.height
        if self.view is None or cols < 4 or rows < 2:
            return Text("No graph to show.", style="dim")
        if not self.view.scene.keys:
            return Text("The graph is empty.", style="dim")
        key = (cols, rows, self.view.camera, self.view.focus, self.frame_time)
        if self._cache is not None and self._cache[0] == key:
            return self._cache[1]
        frame = self.view.frame(
            self.renderer,
            cols,
            rows,
            color=self.color,  # type: ignore[arg-type]
            time=self.frame_time,
        )
        text = Text.from_ansi(frame.rstrip("\n"), no_wrap=True, end="")
        self._cache = (key, text)
        return text
