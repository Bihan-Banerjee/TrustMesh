"""A view of a scene: layout, camera, and one call to draw a frame for a terminal.

The CLI and (in a later release) the TUI hold a :class:`View`, move its camera, and
ask it for frames sized in terminal cells.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from trustmesh.render3d import backends
from trustmesh.render3d.backends import ColorMode
from trustmesh.render3d.camera import Camera
from trustmesh.render3d.layout import Positions, layout_scene
from trustmesh.render3d.raster import FrameBuffer, LabelMode, line_width_for, render_frame
from trustmesh.render3d.scene import Scene

SCALED_MAX_PIXELS = 640 * 400
OUTLIER_FACTOR = 2.5


@dataclass
class View:
    scene: Scene
    positions: Positions
    camera: Camera = field(default_factory=Camera)
    labels: LabelMode = "path"
    focus: int | None = None
    cell_pixels: tuple[int, int] = backends.DEFAULT_CELL_SIZE

    @classmethod
    def of(
        cls,
        scene: Scene,
        *,
        seed: int = 7,
        cache: Path | None = None,
        labels: LabelMode = "path",
    ) -> View:
        """Lay the scene out and aim the camera at the attack paths (or everything)."""

        positions = layout_scene(scene, seed=seed, cache=cache)
        view = cls(scene, positions, labels=labels)
        view.camera = view.framing()
        return view

    def framing(self, camera: Camera | None = None) -> Camera:
        """A camera that shows the whole graph, highlighted paths included.

        A few nodes far from everything else (an isolated role pushed out by the
        layout) would shrink the rest to a speck, so nodes beyond
        :data:`OUTLIER_FACTOR` times the typical distance from the center are left
        out of the fit. Nodes on a highlighted path always count.
        """

        camera = camera or self.camera
        positions = np.asarray(self.positions, dtype=np.float64)
        if len(positions) == 0:
            return camera
        keep = np.ones(len(positions), dtype=np.bool_)
        if len(positions) >= 12:
            center = np.median(positions, axis=0)
            distance = np.linalg.norm(positions - center, axis=1)
            typical = float(np.percentile(distance, 75))
            if typical > 0:
                keep = distance <= OUTLIER_FACTOR * typical
        keep[self.scene.focus] = True
        return camera.fit(positions[keep])

    def pixel_size(self, renderer: str, cols: int, rows: int) -> tuple[int, int]:
        """The frame size in pixels for ``cols`` by ``rows`` cells.

        Kitty and iTerm2 scale an image to the cells it is placed in, so their frames
        are capped at :data:`SCALED_MAX_PIXELS` to keep animation smooth. Sixel is
        shown pixel for pixel, so it uses the terminal's real cell size.
        """

        if renderer in backends.CELL_PIXELS:
            pw, ph = backends.CELL_PIXELS[renderer]
            return cols * pw, rows * ph
        width, height = cols * self.cell_pixels[0], rows * self.cell_pixels[1]
        if renderer in ("kitty", "iterm") and width * height > SCALED_MAX_PIXELS:
            scale = (SCALED_MAX_PIXELS / (width * height)) ** 0.5
            width, height = max(1, int(width * scale)), max(1, int(height * scale))
        return width, height

    def raster(
        self, renderer: str, cols: int, rows: int, time: float = 0.0
    ) -> FrameBuffer:
        width, height = self.pixel_size(renderer, cols, rows)
        return render_frame(
            self.scene,
            self.positions,
            self.camera,
            width,
            height,
            time=time,
            labels=self.labels if renderer in backends.CHARACTER_BACKENDS else "none",
            focus=self.focus,
        )

    def frame(
        self,
        renderer: str,
        cols: int,
        rows: int,
        *,
        color: ColorMode = "truecolor",
        time: float = 0.0,
    ) -> str:
        """One frame as terminal output, ``cols`` by ``rows`` cells."""

        fb = self.raster(renderer, cols, rows, time)
        if renderer in backends.CHARACTER_BACKENDS:
            return backends.encode_characters(fb, renderer, color)
        return backends.encode_pixels(fb, renderer, cols, rows)

    def image(self, width: int, height: int, time: float = 0.0) -> np.ndarray:
        """The frame as an RGB image of ``width`` by ``height`` pixels."""

        fb = render_frame(
            self.scene,
            self.positions,
            self.camera,
            width,
            height,
            time=time,
            labels="none",
            focus=self.focus,
            line_width=line_width_for(width, height),
        )
        return fb.composite()
