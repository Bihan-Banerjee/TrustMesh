"""3D rendering of the identity graph in a terminal.

Needs numpy (the ``tui`` extra): ``pip install 'trustmesh[tui]'``.

The pipeline: :mod:`~trustmesh.render3d.scene` (graph and findings to arrays),
:mod:`~trustmesh.render3d.layout` (3D force-directed positions),
:mod:`~trustmesh.render3d.camera` (orbit camera, perspective),
:mod:`~trustmesh.render3d.raster` (depth-tested lines and shaded discs),
:mod:`~trustmesh.render3d.backends` (braille, half-block, ASCII, kitty, iTerm2,
Sixel), and :mod:`~trustmesh.render3d.detect` (which of those this terminal shows).
:class:`~trustmesh.render3d.view.View` ties them together.
"""

from __future__ import annotations

try:
    import numpy  # noqa: F401
except ImportError as exc:  # pragma: no cover - exercised without the extra
    raise ImportError(
        "terminal 3D rendering needs the 'tui' extra: pip install 'trustmesh[tui]'"
    ) from exc

from trustmesh.render3d.camera import Camera
from trustmesh.render3d.scene import Scene, build_scene, highlight_paths
from trustmesh.render3d.view import View

__all__ = ["Camera", "Scene", "View", "build_scene", "highlight_paths"]
