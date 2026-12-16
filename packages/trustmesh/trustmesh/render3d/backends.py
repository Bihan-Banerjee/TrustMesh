"""Turn a frame buffer into terminal output.

Character backends work in any terminal that can show the characters:

- ``braille``: 2x4 dots per cell (U+2800 block), each cell in one color. The
  finest lines, and the default.
- ``halfblock``: an upper and a lower half per cell (U+2580, U+2584), each with
  its own color. Solid, filled-looking nodes.
- ``ascii``: a shade ramp of plain ASCII, for any terminal, log, or encoding.

Pixel backends send a real image:

- ``kitty``: the kitty graphics protocol (kitty, WezTerm, Ghostty, Konsole).
- ``iterm``: iTerm2 inline images (iTerm2, WezTerm, VS Code with images on).
- ``sixel``: DEC Sixel (foot, mlterm, xterm -ti vt340, Windows Terminal 1.22+).

Color modes for character backends: ``truecolor`` (24-bit), ``256`` (the xterm
palette), or ``none`` (NO_COLOR, pipes, and logs).
"""

from __future__ import annotations

import base64
import re
import struct
import zlib
from dataclasses import dataclass
from typing import Literal

import numpy as np
import numpy.typing as npt

from trustmesh.render3d import palette
from trustmesh.render3d.raster import FrameBuffer

ColorMode = Literal["truecolor", "256", "none"]
RendererName = Literal["kitty", "iterm", "sixel", "halfblock", "braille", "ascii"]

CHARACTER_BACKENDS: tuple[RendererName, ...] = ("braille", "halfblock", "ascii")
PIXEL_BACKENDS: tuple[RendererName, ...] = ("kitty", "iterm", "sixel")
ALL_BACKENDS: tuple[RendererName, ...] = PIXEL_BACKENDS + CHARACTER_BACKENDS

# Pixels per character cell for each character backend. Terminal cells are about
# twice as tall as wide, so these keep pixels close to square.
CELL_PIXELS: dict[str, tuple[int, int]] = {
    "braille": (2, 4),
    "halfblock": (1, 2),
    "ascii": (2, 4),
}
DEFAULT_CELL_SIZE = (10, 20)  # pixel size of a terminal cell, when unknown

ASCII_RAMP = " .:-=+*#%@"
LIT = 0.32  # coverage at which a braille dot or half block is drawn
_BRAILLE_BITS = np.array([[0x01, 0x08], [0x02, 0x10], [0x04, 0x20], [0x40, 0x80]])
RESET = "\x1b[0m"


@dataclass(frozen=True)
class Grid:
    """Character output before encoding: glyphs and per-cell colors."""

    chars: npt.NDArray[np.str_]  # (rows, cols)
    fg: npt.NDArray[np.float32] | None  # (rows, cols, 3) or None
    bg: npt.NDArray[np.float32] | None  # (rows, cols, 3), NaN where unset
    rows: int
    cols: int


# Colors -----------------------------------------------------------------------


def _xterm256(rgb: npt.NDArray[np.float32]) -> npt.NDArray[np.int64]:
    """The nearest xterm-256 color: the 6x6x6 cube or the 24-step gray ramp."""

    c = np.clip(rgb, 0, 255)
    levels = np.array([0, 95, 135, 175, 215, 255], dtype=np.float32)
    cube_i = np.abs(c[..., None] - levels).argmin(axis=-1)
    cube = levels[cube_i]
    cube_code = 16 + 36 * cube_i[..., 0] + 6 * cube_i[..., 1] + cube_i[..., 2]
    gray = c.mean(axis=-1)
    gray_i = np.clip(np.rint((gray - 8) / 10), 0, 23).astype(np.int64)
    gray_level = 8 + 10 * gray_i
    cube_err = ((c - cube) ** 2).sum(axis=-1)
    gray_err = ((c - gray_level[..., None]) ** 2).sum(axis=-1)
    out: npt.NDArray[np.int64] = np.where(
        gray_err < cube_err, 232 + gray_i, cube_code
    ).astype(np.int64)
    return out


def _color_keys(rgb: npt.NDArray[np.float32], mode: ColorMode) -> npt.NDArray[np.int64]:
    """An integer per color, equal for colors that encode the same."""

    if mode == "truecolor":
        q = np.clip(np.rint(rgb / 4) * 4, 0, 252).astype(np.int64)
        keys: npt.NDArray[np.int64] = (q[..., 0] << 16) | (q[..., 1] << 8) | q[..., 2]
        return keys
    return _xterm256(rgb)


def _key_code(key: int, mode: ColorMode, layer: int) -> str:
    if mode == "truecolor":
        return f"{layer};2;{key >> 16};{(key >> 8) & 255};{key & 255}"
    return f"{layer};5;{key}"


def encode_grid(grid: Grid, mode: ColorMode) -> str:
    """Render a grid to text, emitting color codes only where they change.

    Each cell gets a style key (foreground and background color together); a code
    is written only where the key differs from the cell before it. Only the
    distinct styles of a frame (usually a few hundred) are formatted as strings.
    """

    chars = grid.chars.astype(object)
    if mode == "none" or grid.fg is None:
        return "\n".join("".join(row).rstrip() for row in chars.tolist())

    fg = _color_keys(grid.fg, mode)
    if grid.bg is not None:
        has_bg = ~np.isnan(grid.bg[..., 0])
        bg = np.where(has_bg, _color_keys(np.nan_to_num(grid.bg), mode), -1)
    else:
        has_bg = np.zeros((grid.rows, grid.cols), dtype=np.bool_)
        bg = np.full((grid.rows, grid.cols), -1, dtype=np.int64)
    blank = (grid.chars == " ") & ~has_bg
    # One integer per style; -1 for unstyled blanks.
    pair = np.where(blank, -1, fg * (1 << 25) + (bg + 1))
    styles, inverse = np.unique(pair, return_inverse=True)
    inverse = inverse.reshape(pair.shape)
    codes = []
    for value in styles.tolist():
        if value < 0:
            codes.append(RESET)
            continue
        f, b = divmod(value, 1 << 25)
        code = _key_code(f, mode, 38)
        if b > 0:
            code = f"{code};{_key_code(b - 1, mode, 48)}"
        codes.append(f"\x1b[0;{code}m")
    prefix = np.array(codes, dtype=object)[inverse]
    previous = np.concatenate([np.full((grid.rows, 1), -2), pair[:, :-1]], axis=1)
    changed = pair != previous
    changed[:, 0] = pair[:, 0] >= 0  # rows start unstyled
    pieces = np.where(changed, prefix + chars, chars)

    # Drop trailing unstyled blanks on each row.
    nonblank = ~blank
    last = np.where(
        nonblank.any(axis=1), grid.cols - np.argmax(nonblank[:, ::-1], axis=1), 0
    )
    lines = []
    for r, row in enumerate(pieces.tolist()):
        end = int(last[r])
        text = "".join(row[:end])
        if end and pair[r, end - 1] >= 0:
            text += RESET
        lines.append(text)
    return "\n".join(lines)


# Character backends -------------------------------------------------------------


def _cells(fb: FrameBuffer, pw: int, ph: int) -> tuple[int, int]:
    return fb.height // ph, fb.width // pw


def _blocks(
    a: npt.NDArray[np.float32], rows: int, cols: int, pw: int, ph: int
) -> npt.NDArray[np.float32]:
    """View (h, w, ...) as (rows, ph, cols, pw, ...): reduce over axes 1 and 3."""

    a = a[: rows * ph, : cols * pw]
    return a.reshape(rows, ph, cols, pw, *a.shape[2:])


def _mean_color(
    rgb: npt.NDArray[np.float32],
    weight: npt.NDArray[np.float32],
    rows: int,
    cols: int,
    pw: int,
    ph: int,
) -> npt.NDArray[np.float32]:
    """Weighted mean color of each cell's block of pixels.

    Only drawn pixels contribute, so the cost follows what is on screen, not the
    frame size (a graph leaves most of a frame empty).
    """

    ys, xs = np.nonzero(weight)
    out = np.zeros((rows * cols, 3), dtype=np.float32)
    if ys.size == 0:
        return out.reshape(rows, cols, 3)
    w = weight[ys, xs].astype(np.float64)
    cell = (ys // ph) * cols + xs // pw
    total = np.bincount(cell, weights=w, minlength=rows * cols)
    colors = rgb[ys, xs]
    for channel in range(3):
        summed = np.bincount(cell, weights=w * colors[:, channel], minlength=rows * cols)
        out[:, channel] = summed / np.maximum(total, 1e-9)
    return out.reshape(rows, cols, 3)


_BRAILLE_CHARS = np.array([" "] + [chr(0x2800 + i) for i in range(1, 256)])


def braille_grid(fb: FrameBuffer) -> Grid:
    rows, cols = _cells(fb, 2, 4)
    cov = fb.coverage[: rows * 4, : cols * 2]
    lit = cov >= LIT
    weights = np.tile(_BRAILLE_BITS, (rows, cols))
    codes = _blocks((lit * weights).astype(np.int64), rows, cols, 2, 4).sum(axis=(1, 3))
    chars = _BRAILLE_CHARS[codes]
    fg = _mean_color(fb.rgb[: rows * 4, : cols * 2], cov * lit, rows, cols, 2, 4)
    return Grid(chars, fg, None, rows, cols)


def halfblock_grid(fb: FrameBuffer) -> Grid:
    rows, cols = _cells(fb, 1, 2)
    cov = fb.coverage[: rows * 2, :cols]
    rgb = fb.rgb[: rows * 2, :cols] * np.clip(cov * 1.35, 0, 1)[..., None]
    top, bottom = rgb[0::2], rgb[1::2]
    top_on, bottom_on = cov[0::2] >= LIT, cov[1::2] >= LIT
    chars = np.full((rows, cols), " ", dtype=np.str_)
    chars[top_on] = "▀"
    chars[bottom_on & ~top_on] = "▄"
    fg = np.where((bottom_on & ~top_on)[..., None], bottom, top).astype(np.float32)
    bg = np.full((rows, cols, 3), np.nan, dtype=np.float32)
    both = top_on & bottom_on
    bg[both] = bottom[both]
    return Grid(chars, fg, bg, rows, cols)


def ascii_grid(fb: FrameBuffer) -> Grid:
    rows, cols = _cells(fb, 2, 4)
    cov = fb.coverage[: rows * 4, : cols * 2]
    rgb = fb.rgb[: rows * 4, : cols * 2]
    luminance = (rgb @ np.array([0.2126, 0.7152, 0.0722], dtype=np.float32)) / 255.0
    weight = _blocks(
        np.asarray(cov * (0.45 + 0.55 * luminance), dtype=np.float32), rows, cols, 2, 4
    )
    # Mean and peak together: a thin line still shows; a filled disc gets the
    # densest characters.
    value = 0.55 * weight.mean(axis=(1, 3)) + 0.45 * weight.max(axis=(1, 3))
    level = np.clip(np.rint(value * (len(ASCII_RAMP) - 1) * 1.25), 0, len(ASCII_RAMP) - 1)
    ramp = np.array(list(ASCII_RAMP))
    chars = ramp[level.astype(np.int64)]
    fg = _mean_color(rgb, cov, rows, cols, 2, 4)
    return Grid(chars, fg, None, rows, cols)


_GRIDS = {"braille": braille_grid, "halfblock": halfblock_grid, "ascii": ascii_grid}


def overlay_labels(
    grid: Grid, fb: FrameBuffer, pw: int, ph: int, ascii_only: bool
) -> Grid:
    """Write node labels into the grid, over whatever is drawn there."""

    if not fb.labels:
        return grid
    chars = grid.chars.copy()
    fg = grid.fg.copy() if grid.fg is not None else None
    bg = grid.bg.copy() if grid.bg is not None else None
    for label in fb.labels:
        row = int(label.y // ph)
        col = int(label.x // pw)
        if not 0 <= row < grid.rows:
            continue
        text = label.text
        if ascii_only:
            text = text.encode("ascii", "replace").decode("ascii")
        for offset, ch in enumerate(text):
            c = col + offset
            if c < 0:
                continue
            if c >= grid.cols:
                break
            chars[row, c] = ch
            if fg is not None:
                fg[row, c] = palette.LABEL_FOCUS if label.focus else palette.LABEL
            if bg is not None:
                bg[row, c] = np.nan
    return Grid(chars, fg, bg, grid.rows, grid.cols)


def encode_characters(fb: FrameBuffer, renderer: str, mode: ColorMode) -> str:
    pw, ph = CELL_PIXELS[renderer]
    grid = overlay_labels(
        _GRIDS[renderer](fb), fb, pw, ph, ascii_only=renderer == "ascii"
    )
    return encode_grid(grid, mode)


# Pixel backends -----------------------------------------------------------------


def png_bytes(image: npt.NDArray[np.uint8], level: int = 6) -> bytes:
    """Encode an (h, w, 3) RGB image as PNG, with no image library."""

    height, width = image.shape[:2]
    raw = np.zeros((height, width * 3 + 1), dtype=np.uint8)
    raw[:, 1:] = image.reshape(height, width * 3)

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(raw.tobytes(), level))
        + chunk(b"IEND", b"")
    )


def kitty(image: npt.NDArray[np.uint8], cols: int, rows: int, image_id: int = 7) -> str:
    """The kitty graphics protocol: zlib-compressed RGB, sent in 4 KiB chunks.

    Reusing ``image_id`` replaces the previous frame, so an animation does not pile
    up images.
    """

    height, width = image.shape[:2]
    payload = base64.standard_b64encode(zlib.compress(image.tobytes(), 1)).decode("ascii")
    chunks = [payload[i : i + 4096] for i in range(0, len(payload), 4096)] or [""]
    out = []
    for i, data in enumerate(chunks):
        more = 1 if i < len(chunks) - 1 else 0
        if i == 0:
            keys = (
                f"a=T,f=24,o=z,s={width},v={height},c={cols},r={rows},"
                f"i={image_id},p=1,q=2,m={more}"
            )
        else:
            keys = f"m={more}"
        out.append(f"\x1b_G{keys};{data}\x1b\\")
    return "".join(out)


def iterm(image: npt.NDArray[np.uint8], cols: int, rows: int) -> str:
    """iTerm2 inline image (OSC 1337), as PNG."""

    data = png_bytes(image, level=1)
    encoded = base64.standard_b64encode(data).decode("ascii")
    return (
        f"\x1b]1337;File=inline=1;size={len(data)};width={cols};height={rows};"
        f"preserveAspectRatio=0:{encoded}\x07"
    )


_RLE = re.compile(r"(.)\1{3,}")
_PAD = 216  # palette index used for rows below the image


def _rle(match: re.Match[str]) -> str:
    return f"!{len(match.group(0))}{match.group(1)}"


def sixel(
    image: npt.NDArray[np.uint8], background: palette.RGB = palette.BACKGROUND
) -> str:
    """DEC Sixel with a fixed 216-color palette (6 levels per channel).

    Pixels in the background's palette color are left transparent (P2=1), so the
    terminal's own background shows through and nothing is sent for them. Each
    color of each six-row band is sent only over the columns it occupies.
    """

    height, width = image.shape[:2]
    level = (image.astype(np.int64) * 5 + 127) // 255
    index = level[..., 0] * 36 + level[..., 1] * 6 + level[..., 2]
    bg_level = [(c * 5 + 127) // 255 for c in background]
    skip = bg_level[0] * 36 + bg_level[1] * 6 + bg_level[2]
    pad = (-height) % 6
    if pad:
        index = np.vstack([index, np.full((pad, width), _PAD, dtype=np.int64)])
    bands = index.reshape(-1, 6, width)
    nbands = bands.shape[0]
    keys = (np.arange(nbands)[:, None, None] * (_PAD + 1) + bands).ravel()
    present = np.bincount(keys, minlength=nbands * (_PAD + 1)).reshape(nbands, _PAD + 1)
    present[:, skip] = 0
    present[:, _PAD] = 0
    used = np.nonzero(present.any(axis=0))[0]

    out = [f'\x1bP0;1;0q"1;1;{width};{height}']
    for i in used.tolist():
        r, g, b = i // 36, (i // 6) % 6, i % 6
        out.append(f"#{i};2;{r * 20};{g * 20};{b * 20}")
    weights = (1 << np.arange(6)).reshape(6, 1)
    for band_i in range(bands.shape[0]):
        band = bands[band_i]
        lines = []
        for color in np.nonzero(present[band_i])[0].tolist():
            bits = ((band == color) * weights).sum(axis=0)
            nz = np.nonzero(bits)[0]
            lo, hi = int(nz[0]), int(nz[-1])
            segment = (bits[lo : hi + 1] + 63).astype(np.uint8).tobytes().decode("ascii")
            lead = f"!{lo}?" if lo > 3 else "?" * lo
            lines.append(f"#{color}{lead}{_RLE.sub(_rle, segment)}")
        out.append("$".join(lines) + "-")
    out.append("\x1b\\")
    return "".join(out)


def encode_pixels(fb: FrameBuffer, renderer: str, cols: int, rows: int) -> str:
    image = fb.composite()
    if renderer == "kitty":
        return kitty(image, cols, rows)
    if renderer == "iterm":
        return iterm(image, cols, rows)
    if renderer == "sixel":
        return sixel(image)
    raise ValueError(f"unknown pixel renderer: {renderer}")
