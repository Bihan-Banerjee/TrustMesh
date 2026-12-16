"""An orbit camera with perspective projection.

The camera circles a target point: ``yaw`` turns around the vertical axis,
``pitch`` tilts up and down, and ``distance`` is how far away it sits. Pixels are
square: character backends choose a cell geometry (braille 2x4, half-block 1x2)
whose pixels are close to square on a typical terminal font.

The camera is immutable; every move returns a new camera.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, replace

import numpy as np
import numpy.typing as npt

Vector = tuple[float, float, float]
FloatArray = npt.NDArray[np.float32]

NEAR = 0.05
PITCH_LIMIT = 1.45  # radians, just short of straight up or down
MIN_DISTANCE = 0.3
MAX_DISTANCE = 1e4


@dataclass(frozen=True)
class Projection:
    """Projected points: screen coordinates, view depth, and which are in front."""

    xy: FloatArray  # (n, 2) pixel coordinates, y down
    depth: FloatArray  # (n,) distance along the view direction
    visible: npt.NDArray[np.bool_]  # (n,) in front of the near plane
    focal: float  # pixels per world unit at depth 1


@dataclass(frozen=True)
class Camera:
    yaw: float = 0.6
    pitch: float = 0.35
    distance: float = 6.0
    target: Vector = (0.0, 0.0, 0.0)
    fov: float = math.radians(50)

    # Geometry -----------------------------------------------------------------

    def eye(self) -> npt.NDArray[np.float64]:
        cp = math.cos(self.pitch)
        offset = np.array(
            [cp * math.sin(self.yaw), math.sin(self.pitch), cp * math.cos(self.yaw)]
        )
        eye: npt.NDArray[np.float64] = np.asarray(
            np.asarray(self.target, dtype=np.float64) + offset * self.distance,
            dtype=np.float64,
        )
        return eye

    def basis(
        self,
    ) -> tuple[npt.NDArray[np.float64], npt.NDArray[np.float64], npt.NDArray[np.float64]]:
        """Right, up, and forward unit vectors of the view."""

        forward = np.asarray(self.target, dtype=np.float64) - self.eye()
        forward /= np.linalg.norm(forward)
        right = np.cross(forward, np.array([0.0, 1.0, 0.0]))
        right /= np.linalg.norm(right)
        up = np.cross(right, forward)
        return right, up, forward

    def focal(self, width: int, height: int) -> float:
        """Pixels per world unit at depth 1: the field of view spans the short side."""

        return 0.5 * min(width, height) / math.tan(self.fov / 2)

    def project(self, points: npt.ArrayLike, width: int, height: int) -> Projection:
        pts = np.asarray(points, dtype=np.float64).reshape(-1, 3)
        right, up, forward = self.basis()
        rel = pts - self.eye()
        x = rel @ right
        y = rel @ up
        z = rel @ forward
        visible = z > NEAR
        safe = np.where(visible, z, 1.0)
        focal = self.focal(width, height)
        sx = width / 2 + focal * x / safe
        sy = height / 2 - focal * y / safe
        return Projection(
            xy=np.stack([sx, sy], axis=1).astype(np.float32),
            depth=z.astype(np.float32),
            visible=visible,
            focal=focal,
        )

    # Moves ---------------------------------------------------------------------

    def orbit(self, dyaw: float = 0.0, dpitch: float = 0.0) -> Camera:
        pitch = max(-PITCH_LIMIT, min(PITCH_LIMIT, self.pitch + dpitch))
        yaw = (self.yaw + dyaw + math.pi) % math.tau - math.pi  # wrap into [-pi, pi)
        return replace(self, yaw=yaw, pitch=pitch)

    def zoom(self, factor: float) -> Camera:
        """``factor`` below 1 moves closer."""

        distance = max(MIN_DISTANCE, min(MAX_DISTANCE, self.distance * factor))
        return replace(self, distance=distance)

    def pan(self, dx: float, dy: float) -> Camera:
        """Move the target along the screen axes, in fractions of the distance."""

        right, up, _ = self.basis()
        moved = np.asarray(self.target) + (right * dx + up * dy) * self.distance
        return replace(self, target=_vec(moved))

    def focus(self, point: npt.ArrayLike) -> Camera:
        return replace(self, target=_vec(np.asarray(point, dtype=np.float64)))

    def fit(self, points: npt.ArrayLike, margin: float = 1.12) -> Camera:
        """Aim at the points' center from far enough that all of them are in view."""

        pts = np.asarray(points, dtype=np.float64).reshape(-1, 3)
        if len(pts) == 0:
            return self
        center = (pts.min(axis=0) + pts.max(axis=0)) / 2
        radius = float(np.max(np.linalg.norm(pts - center, axis=1))) + 0.3
        distance = radius / math.sin(self.fov / 2) * margin
        return replace(
            self,
            target=_vec(center),
            distance=max(MIN_DISTANCE, min(MAX_DISTANCE, distance)),
        )


def _vec(a: npt.NDArray[np.float64]) -> Vector:
    return (float(a[0]), float(a[1]), float(a[2]))
