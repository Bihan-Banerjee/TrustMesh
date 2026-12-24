"""Rasterize a scene into a color, coverage, and depth buffer.

Everything drawn becomes a list of samples (pixel, depth, color, coverage), and a
depth buffer keeps the nearest sample for every pixel. That keeps the whole frame
to a few vectorized numpy passes, with no per-pixel Python.

- **Edges** are anti-aliased lines (Xiaolin Wu: two pixels across the line, shared
  by coverage), depth-interpolated along their length and colored by verb.
  Conditional edges are dashed. Edges on a highlighted attack path are bright and
  carry a pulse that travels from the path's source to its target over time.
- **Nodes** are discs, shaded as spheres lit from the upper left, sized by kind and
  perspective, so near nodes are bigger and hide what is behind them.
- **Depth cueing**: far things are dimmer, so the 3D shape reads in a still frame.

The buffer keeps colors and coverage apart. Character backends light a cell's dots
where coverage is high and use the color as is; pixel backends blend the color
over the background by coverage.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

import numpy as np
import numpy.typing as npt

from trustmesh.render3d import palette
from trustmesh.render3d.camera import Camera, Projection
from trustmesh.render3d.scene import Scene

FloatArray = npt.NDArray[np.float32]
IntArray = npt.NDArray[np.int64]
LabelMode = Literal["none", "path", "all"]
Shade = Callable[[FloatArray], FloatArray]

EDGE_ALPHA = 0.7
EDGE_ALPHA_DIMMED = 0.42
NODE_DIMMED = 0.55
MIN_COVERAGE = 0.18
FOG = 0.55  # how much the farthest point is darkened
PULSE_WIDTH = 0.07
_LIGHT = np.array([-0.45, -0.55, 0.70])
_LIGHT = _LIGHT / np.linalg.norm(_LIGHT)


@dataclass(frozen=True)
class Label:
    """Text to draw near a node, in pixel coordinates."""

    x: float
    y: float
    text: str
    depth: float
    focus: bool = False


@dataclass
class FrameBuffer:
    width: int
    height: int
    rgb: FloatArray  # (h, w, 3), 0-255, not blended
    coverage: FloatArray  # (h, w), 0-1
    depth: FloatArray  # (h, w), inf where nothing was drawn
    labels: list[Label] = field(default_factory=list)

    @classmethod
    def empty(cls, width: int, height: int) -> FrameBuffer:
        return cls(
            width=width,
            height=height,
            rgb=np.zeros((height, width, 3), dtype=np.float32),
            coverage=np.zeros((height, width), dtype=np.float32),
            depth=np.full((height, width), np.inf, dtype=np.float32),
        )

    def composite(
        self, background: palette.RGB = palette.BACKGROUND
    ) -> npt.NDArray[np.uint8]:
        """The frame as an RGB image, blended over ``background``."""

        out = np.empty((self.height, self.width, 3), dtype=np.uint8)
        out[:] = background
        drawn = self.coverage > 0
        if drawn.any():
            alpha = self.coverage[drawn][:, None]
            bg = np.asarray(background, dtype=np.float32)
            mixed = self.rgb[drawn] * alpha + bg * (1.0 - alpha)
            out[drawn] = np.clip(mixed + 0.5, 0, 255).astype(np.uint8)
        return out


@dataclass
class _Samples:
    flat: list[IntArray] = field(default_factory=list)
    depth: list[FloatArray] = field(default_factory=list)
    color: list[FloatArray] = field(default_factory=list)
    alpha: list[FloatArray] = field(default_factory=list)

    def add(
        self, flat: IntArray, depth: FloatArray, color: FloatArray, alpha: FloatArray
    ) -> None:
        keep = alpha >= MIN_COVERAGE
        if keep.any():
            self.flat.append(flat[keep])
            self.depth.append(depth[keep])
            self.color.append(color[keep])
            self.alpha.append(alpha[keep])


def line_width_for(width: int, height: int) -> int:
    """Edge thickness that reads well at an image size: 1 pixel per ~360 pixels."""

    return max(1, round(min(width, height) / 360))


def render_frame(
    scene: Scene,
    positions: npt.ArrayLike,
    camera: Camera,
    width: int,
    height: int,
    *,
    time: float = 0.0,
    labels: LabelMode = "path",
    focus: int | None = None,
    line_width: int = 1,
) -> FrameBuffer:
    """Draw ``scene`` at ``positions`` as seen by ``camera``.

    ``time`` (seconds) moves the pulse along highlighted paths. ``focus`` is a node
    index to label and brighten (the TUI's selected node). ``line_width`` is the
    edge thickness in pixels (see :func:`line_width_for`).
    """

    fb = FrameBuffer.empty(width, height)
    if scene.node_count == 0 or width <= 0 or height <= 0:
        return fb
    proj = camera.project(positions, width, height)
    visible_depths = proj.depth[proj.visible]
    if visible_depths.size == 0:
        return fb
    near, far = float(visible_depths.min()), float(visible_depths.max())
    # Fog over the depth range, but never steeper than over 60% of the viewing
    # distance: in a small graph the farther node is not much farther away.
    span = max(far - near, 0.6 * camera.distance, 1e-6)

    def shade(depth: FloatArray) -> FloatArray:
        fog = np.clip((depth - near) / span, 0.0, 1.0)
        out: FloatArray = (1.0 - FOG * fog).astype(np.float32)
        return out

    dimmed = bool(scene.paths)
    samples = _Samples()
    _edges(
        scene,
        proj.xy,
        proj.depth,
        proj.visible,
        width,
        height,
        time,
        dimmed,
        shade,
        samples,
        max(1, int(line_width)),
    )
    _nodes(scene, proj, width, height, dimmed, focus, shade, samples)
    _resolve(fb, samples)
    fb.labels = _labels(scene, proj, labels, focus)
    return fb


def _edges(
    scene: Scene,
    xy: FloatArray,
    depth: FloatArray,
    visible: npt.NDArray[np.bool_],
    width: int,
    height: int,
    time: float,
    dimmed: bool,
    shade: Shade,
    samples: _Samples,
    line_width: int = 1,
) -> None:
    if scene.edge_count == 0:
        return
    keep = visible[scene.edge_src] & visible[scene.edge_dst]
    if not keep.any():
        return
    a, b = scene.edge_src[keep], scene.edge_dst[keep]
    p0, p1 = xy[a].astype(np.float64), xy[b].astype(np.float64)
    z0, z1 = depth[a].astype(np.float64), depth[b].astype(np.float64)
    # Skip edges that are far off screen entirely.
    lo = np.minimum(p0, p1)
    hi = np.maximum(p0, p1)
    onscreen = (
        (hi[:, 0] >= -1) & (lo[:, 0] <= width) & (hi[:, 1] >= -1) & (lo[:, 1] <= height)
    )
    if not onscreen.any():
        return
    sel = np.nonzero(keep)[0][onscreen]
    p0, p1, z0, z1 = p0[onscreen], p1[onscreen], z0[onscreen], z1[onscreen]

    d = p1 - p0
    steep = np.abs(d[:, 1]) > np.abs(d[:, 0])
    length = np.maximum(np.abs(d).max(axis=1), 1.0)
    # Clip very long edges (a node right at the camera) to a sane sample count.
    count = np.minimum(np.ceil(length).astype(np.int64) + 1, 4 * (width + height))
    edge_of = np.repeat(np.arange(len(count)), count)
    starts = np.cumsum(count) - count
    t = (np.arange(int(count.sum())) - np.repeat(starts, count)) / np.maximum(
        np.repeat(count, count) - 1, 1
    )

    x = p0[edge_of, 0] + d[edge_of, 0] * t
    y = p0[edge_of, 1] + d[edge_of, 1] * t
    z = (z0[edge_of] + (z1 - z0)[edge_of] * t).astype(np.float32)

    emphasis = scene.edge_emphasis[sel][edge_of]
    conditional = scene.edge_conditional[sel][edge_of]
    base = np.where(emphasis, 1.0, EDGE_ALPHA_DIMMED if dimmed else EDGE_ALPHA)
    # Conditional (unproven) edges are dashed: 3 pixels on, 3 off.
    dash = (np.floor(t * length[edge_of] / 3.0).astype(np.int64) % 2) == 1
    base = np.where(conditional & dash, 0.0, base)

    color = scene.edge_color[sel][edge_of].astype(np.float32)
    color *= shade(z)[:, None]
    if emphasis.any():
        start = scene.edge_step[sel][edge_of]
        share = scene.edge_span[sel][edge_of]
        along = start + t * share
        phase = (time * 0.35) % 1.0
        gap = np.abs(along - phase)
        gap = np.minimum(gap, 1.0 - gap)
        pulse = np.exp(-((gap / PULSE_WIDTH) ** 2)) * emphasis
        color = color + (255.0 - color) * (0.75 * pulse)[:, None].astype(np.float32)

    # Wu anti-aliasing: the major axis steps by whole pixels; the minor coordinate
    # is shared by the two pixels it falls between. A wider line adds fully
    # covered pixels between those two.
    steep = steep[edge_of]
    major = np.where(steep, y, x)
    minor = np.where(steep, x, y) - (line_width - 1) / 2.0
    major_i = np.rint(major).astype(np.int64)
    minor_lo = np.floor(minor).astype(np.int64)
    frac = (minor - minor_lo).astype(np.float32)
    weights = [(0, 1.0 - frac)]
    if line_width > 1:
        full = np.ones_like(frac)
        weights += [(k, full) for k in range(1, line_width)]
    weights += [(line_width, frac)]
    for offset, weight in weights:
        mi = minor_lo + offset
        px = np.where(steep, mi, major_i)
        py = np.where(steep, major_i, mi)
        inside = (px >= 0) & (px < width) & (py >= 0) & (py < height)
        alpha = (base * weight).astype(np.float32)
        samples.add(
            (py * width + px)[inside],
            z[inside],
            color[inside],
            alpha[inside],
        )


_DISC_CACHE: dict[int, tuple[IntArray, IntArray, FloatArray]] = {}


def _disc(radius: int) -> tuple[IntArray, IntArray, FloatArray]:
    """Pixel offsets of a disc of integer bounding radius, and their distance."""

    hit = _DISC_CACHE.get(radius)
    if hit is None:
        r = np.arange(-radius, radius + 1)
        oy, ox = np.meshgrid(r, r, indexing="ij")
        dist = np.sqrt(ox**2 + oy**2).astype(np.float32)
        hit = (ox.ravel().astype(np.int64), oy.ravel().astype(np.int64), dist.ravel())
        _DISC_CACHE[radius] = hit
    return hit


def _nodes(
    scene: Scene,
    proj: Projection,
    width: int,
    height: int,
    dimmed: bool,
    focus: int | None,
    shade: Shade,
    samples: _Samples,
) -> None:
    idx = np.nonzero(proj.visible)[0]  # render_frame returns early when none are
    depth = proj.depth[idx]
    r_px = np.maximum(scene.node_radius[idx] * proj.focal / depth, 0.75)
    cx, cy = proj.xy[idx, 0], proj.xy[idx, 1]
    onscreen = (
        (cx + r_px >= 0) & (cx - r_px < width) & (cy + r_px >= 0) & (cy - r_px < height)
    )
    idx, depth, r_px, cx, cy = (
        idx[onscreen],
        depth[onscreen],
        r_px[onscreen],
        cx[onscreen],
        cy[onscreen],
    )
    if idx.size == 0:
        return
    brightness = shade(depth)
    if dimmed:
        brightness = np.where(
            scene.node_emphasis[idx], brightness, brightness * NODE_DIMMED
        )
    if focus is not None:
        brightness = np.where(
            idx == focus, np.maximum(brightness, 1.0) * 1.15, brightness
        )
    color_all = scene.node_color[idx] * brightness[:, None]
    world_r = scene.node_radius[idx]

    bounding = np.minimum(np.ceil(r_px + 0.5).astype(np.int64), max(width, height))
    for radius in np.unique(bounding):
        group = np.nonzero(bounding == radius)[0]
        ox, oy, dist = _disc(int(radius))
        r = r_px[group][:, None]
        cover = np.clip(r + 0.5 - dist[None, :], 0.0, 1.0)
        px = np.rint(cx[group])[:, None].astype(np.int64) + ox[None, :]
        py = np.rint(cy[group])[:, None].astype(np.int64) + oy[None, :]
        # Sphere shading: the surface normal from the offset inside the disc.
        nx = ox[None, :] / r
        ny = oy[None, :] / r
        nz = np.sqrt(np.clip(1.0 - nx**2 - ny**2, 0.0, 1.0))
        lambert = 0.38 + 0.62 * np.clip(
            nx * _LIGHT[0] + ny * _LIGHT[1] + nz * _LIGHT[2], 0, 1
        )
        color = color_all[group][:, None, :] * lambert[..., None]
        z = depth[group][:, None] - world_r[group][:, None] * nz
        inside = (px >= 0) & (px < width) & (py >= 0) & (py < height) & (cover > 0)
        samples.add(
            (py * width + px)[inside],
            z[inside].astype(np.float32),
            np.minimum(color[inside], 255.0).astype(np.float32),
            cover[inside].astype(np.float32),
        )


def _resolve(fb: FrameBuffer, samples: _Samples) -> None:
    if not samples.flat:
        return
    flat = np.concatenate(samples.flat)
    depth = np.concatenate(samples.depth)
    color = np.concatenate(samples.color)
    alpha = np.concatenate(samples.alpha)
    zbuf = fb.depth.reshape(-1)
    np.minimum.at(zbuf, flat, depth)
    win = depth <= zbuf[flat]
    rgb = fb.rgb.reshape(-1, 3)
    cov = fb.coverage.reshape(-1)
    # Ties at equal depth: take the strongest coverage last so it wins.
    order = np.argsort(alpha[win], kind="stable")
    wf = flat[win][order]
    rgb[wf] = color[win][order]
    cov[wf] = alpha[win][order]


def _labels(
    scene: Scene, proj: Projection, mode: LabelMode, focus: int | None
) -> list[Label]:
    if mode == "none" and focus is None:
        return []
    if mode == "all":
        chosen = np.arange(scene.node_count)
    elif mode == "path":
        chosen = np.nonzero(scene.node_emphasis)[0]
    else:
        chosen = np.zeros(0, dtype=np.int64)
    if focus is not None and focus not in set(chosen.tolist()):
        chosen = np.append(chosen, focus)
    out = []
    for i in chosen.tolist():
        if not proj.visible[i]:
            continue
        r = float(scene.node_radius[i] * proj.focal / proj.depth[i])
        out.append(
            Label(
                x=float(proj.xy[i, 0]) + r + 1.0,
                y=float(proj.xy[i, 1]),
                text=scene.labels[i],
                depth=float(proj.depth[i]),
                focus=i == focus,
            )
        )
    # Far labels first, so near ones are drawn over them.
    out.sort(key=lambda label: -label.depth)
    return out
