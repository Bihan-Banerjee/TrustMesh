"""Rasterizer, encoders, golden frames, detection, and the CLI command."""

from __future__ import annotations

import base64
import io
import os
import re
import struct
import zlib
from pathlib import Path

import numpy as np
import pytest
from typer.testing import CliRunner

from trustmesh.cli.main import app
from trustmesh.render3d import backends
from trustmesh.render3d.backends import (
    Grid,
    _xterm256,
    encode_characters,
    encode_grid,
    iterm,
    kitty,
    png_bytes,
    sixel,
)
from trustmesh.render3d.camera import Camera
from trustmesh.render3d.detect import (
    KITTY_QUERY,
    ProbeResult,
    color_mode,
    detect,
    parse_replies,
    probe_terminal,
)
from trustmesh.render3d.raster import FrameBuffer, render_frame
from trustmesh.render3d.scene import scene_from_points
from trustmesh.render3d.view import SCALED_MAX_PIXELS, View

GOLDENS = Path(__file__).parent / "goldens"
ROOT = Path(__file__).resolve().parents[2]
STARTER = ROOT / "scenarios" / "starter-org" / "environment.json"
UPDATE = os.environ.get("TRUSTMESH_UPDATE_GOLDENS") == "1"

RED, BLUE, GREEN = (255, 56, 72), (92, 172, 255), (80, 206, 140)


def _demo_view(labels: str = "all") -> View:
    """A fixed scene with explicit positions, so output does not depend on layout."""

    scene = scene_from_points(
        [("admin", RED), ("ci", BLUE), ("bucket", GREEN), ("dev", BLUE)],
        [(1, 0, BLUE), (3, 1, BLUE), (1, 2, GREEN)],
        radius=0.18,
    )
    positions = np.array(
        [[0.0, 1.0, 0.0], [-1.0, 0.0, 0.3], [1.2, -0.6, -0.4], [-1.8, -1.0, 0.0]],
        dtype=np.float32,
    )
    view = View(scene, positions, labels=labels)  # type: ignore[arg-type]
    view.camera = Camera(yaw=0.3, pitch=0.25).fit(positions)
    return view


def _plain(output: str) -> str:
    """CLI output without color codes, on one line.

    Typer colors its error panels when it sees GITHUB_ACTIONS or FORCE_COLOR, and
    the codes can split a message (an option name is highlighted).
    """

    return " ".join(re.sub(r"\x1b\[[0-9;]*m", "", output).split())


def _check_golden(name: str, text: str) -> None:
    path = GOLDENS / name
    if UPDATE:
        GOLDENS.mkdir(exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8", newline="\n")
    assert path.exists(), f"missing golden {name}; run with TRUSTMESH_UPDATE_GOLDENS=1"
    assert text + "\n" == path.read_text(encoding="utf-8"), f"{name} changed"


# --- golden frames --------------------------------------------------------------


@pytest.mark.parametrize("renderer", ["braille", "halfblock", "ascii"])
def test_golden_text_frames(renderer: str) -> None:
    _check_golden(
        f"demo-{renderer}.txt", _demo_view().frame(renderer, 48, 14, color="none")
    )


def test_golden_truecolor_frame() -> None:
    frame = _demo_view("none").frame("braille", 48, 14, color="truecolor")
    _check_golden("demo-braille-truecolor.txt", frame.replace("\x1b", "\\e"))


def test_frames_are_stable_and_sized() -> None:
    view = _demo_view()
    for renderer in ("braille", "halfblock", "ascii"):
        frame = view.frame(renderer, 40, 12, color="none")
        assert frame == view.frame(renderer, 40, 12, color="none")
        lines = frame.split("\n")
        assert len(lines) == 12
        assert all(len(line) <= 40 for line in lines)
    assert "admin" in view.frame("braille", 40, 12, color="none")


def test_ascii_output_is_pure_ascii() -> None:
    view = _demo_view()
    view.scene.labels[0] = "admin → root"
    assert view.frame("ascii", 40, 12, color="none").isascii()


# --- rasterizer -------------------------------------------------------------------


def test_raster_draws_and_depth_tests() -> None:
    # Two discs on the same line of sight: the nearer one wins the center pixel.
    scene = scene_from_points([("near", RED), ("far", BLUE)], radius=0.4)
    camera = Camera(yaw=0.0, pitch=0.0, distance=5.0)
    _, _, forward = camera.basis()
    positions = np.stack([-forward * 1.0, forward * 1.0]).astype(np.float32)
    fb = render_frame(scene, positions, camera, 80, 80, labels="none")
    center = fb.rgb[40, 40]
    assert fb.coverage[40, 40] > 0.9
    assert center[0] > center[2]  # red, the near node
    assert np.isinf(fb.depth[0, 0])  # the corner is empty


def test_raster_pulse_moves_along_paths() -> None:
    from trustmesh.graph import build_graph, to_graphology
    from trustmesh.ingest.fixture import load_environment
    from trustmesh.reach.analyzer import analyze_graph
    from trustmesh.render3d.scene import build_scene, highlight_paths

    env = load_environment(STARTER)
    graph = build_graph(env)
    scene = build_scene(to_graphology(graph), highlight_paths(analyze_graph(env, graph)))
    view = View.of(scene, cache=None)
    a = view.raster("braille", 60, 20, time=0.0).rgb
    b = view.raster("braille", 60, 20, time=1.3).rgb
    assert not np.array_equal(a, b)


def test_empty_scene_renders() -> None:
    scene = scene_from_points([])
    fb = render_frame(scene, np.zeros((0, 3), np.float32), Camera(), 20, 10)
    assert fb.coverage.max() == 0
    assert (fb.composite() == fb.composite()[0, 0]).all()


def test_composite_blends_over_background() -> None:
    fb = FrameBuffer.empty(2, 1)
    fb.rgb[0, 0] = (255, 255, 255)
    fb.coverage[0, 0] = 0.5
    out = fb.composite(background=(0, 0, 0))
    assert out[0, 0].tolist() == [128, 128, 128]
    assert out[0, 1].tolist() == [0, 0, 0]


# --- encoders -----------------------------------------------------------------------


def _image(w: int = 13, h: int = 7) -> np.ndarray:
    rng = np.random.default_rng(3)
    return rng.integers(0, 256, size=(h, w, 3), dtype=np.uint8)


def _png_pixels(data: bytes) -> np.ndarray:
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    pos, idat, size = 8, b"", (0, 0)
    while pos < len(data):
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        kind = data[pos + 4 : pos + 8]
        body = data[pos + 8 : pos + 8 + length]
        (crc,) = struct.unpack(">I", data[pos + 8 + length : pos + 12 + length])
        assert crc == zlib.crc32(kind + body)
        if kind == b"IHDR":
            size = struct.unpack(">II", body[:8])
        if kind == b"IDAT":
            idat += body
        pos += 12 + length
    w, h = size
    raw = np.frombuffer(zlib.decompress(idat), dtype=np.uint8).reshape(h, w * 3 + 1)
    assert (raw[:, 0] == 0).all()
    return raw[:, 1:].reshape(h, w, 3)


def test_png_round_trips() -> None:
    image = _image()
    assert np.array_equal(_png_pixels(png_bytes(image)), image)


def test_kitty_chunks_and_round_trips() -> None:
    image = _image(120, 90)  # random pixels compress poorly: several chunks
    out = kitty(image, cols=30, rows=10)
    parts = re.findall(r"\x1b_G([^;]*);([^\x1b]*)\x1b\\", out)
    assert len(parts) > 1
    first = dict(kv.split("=") for kv in parts[0][0].split(","))
    assert first["f"] == "24" and first["o"] == "z" and first["q"] == "2"
    assert (first["s"], first["v"], first["c"], first["r"]) == ("120", "90", "30", "10")
    assert all(p[0].endswith("m=1") for p in parts[:-1])
    assert parts[-1][0].endswith("m=0")
    assert all(len(p[1]) <= 4096 for p in parts)
    data = zlib.decompress(base64.b64decode("".join(p[1] for p in parts)))
    assert data == image.tobytes()


def test_iterm_wraps_a_png() -> None:
    image = _image()
    out = iterm(image, cols=8, rows=4)
    match = re.fullmatch(r"\x1b\]1337;File=([^:]*):([A-Za-z0-9+/=]+)\x07", out)
    assert match
    args = dict(kv.split("=") for kv in match.group(1).split(";"))
    payload = base64.b64decode(match.group(2))
    assert args["inline"] == "1" and int(args["size"]) == len(payload)
    assert np.array_equal(_png_pixels(payload), image)


def _decode_sixel(text: str, width: int, height: int) -> np.ndarray:
    """A minimal Sixel decoder: returns palette indices, -1 where transparent."""

    assert text.startswith("\x1bP0;1;0q") and text.endswith("\x1b\\")
    body = text[len("\x1bP0;1;0q") : -2]
    raster = re.match(r'"1;1;(\d+);(\d+)', body)
    assert raster and (int(raster.group(1)), int(raster.group(2))) == (width, height)
    body = body[raster.end() :]
    body = re.sub(r"#\d+;2;\d+;\d+;\d+", "", body)
    out = np.full((height + 6, width), -1)
    band, x, color = 0, 0, 0
    for token in re.findall(r"#\d+|!\d+.|\$|-|[?-~]", body):
        if token.startswith("#"):
            color = int(token[1:])
        elif token == "$":
            x = 0
        elif token == "-":
            band, x = band + 1, 0
        else:
            count, char = (
                (int(token[1:-1]), token[-1]) if token.startswith("!") else (1, token)
            )
            bits = ord(char) - 63
            rows = [row for row in range(6) if bits >> row & 1]
            for row in rows:
                out[band * 6 + row, x : x + count] = color
            x += count
    return out[:height]


def test_sixel_decodes_to_the_quantized_image() -> None:
    image = np.zeros((9, 11, 3), dtype=np.uint8)
    image[:] = (11, 13, 20)  # the background: left transparent
    image[1:5, 2:9] = (255, 0, 0)
    image[6:9, 0:11] = (0, 255, 255)
    text = sixel(image)
    decoded = _decode_sixel(text, 11, 9)
    red = 5 * 36
    cyan = 5 * 6 + 5
    assert (decoded[1:5, 2:9] == red).all()
    assert (decoded[6:9] == cyan).all()
    assert (decoded[0] == -1).all()
    assert "!" in text  # long runs are compressed


def test_xterm256_mapping() -> None:
    colors = np.array(
        [[0, 0, 0], [255, 0, 0], [128, 128, 128], [255, 255, 255]], np.float32
    )
    assert _xterm256(colors).tolist() == [16, 196, 244, 231]


def test_encode_grid_emits_codes_only_on_change() -> None:
    chars = np.array([["a", "b", " ", "c"]])
    fg = np.array([[[255, 0, 0], [255, 0, 0], [0, 0, 0], [0, 0, 255]]], np.float32)
    grid = Grid(chars, fg, None, 1, 4)
    text = encode_grid(grid, "truecolor")
    assert text == "\x1b[0;38;2;252;0;0mab\x1b[0m \x1b[0;38;2;0;0;252mc\x1b[0m"
    assert encode_grid(grid, "256").count("38;5;") == 2
    assert encode_grid(grid, "none") == "ab c"


def test_halfblock_uses_both_halves() -> None:
    fb = FrameBuffer.empty(1, 2)
    fb.coverage[:] = 1.0
    fb.rgb[0, 0] = (255, 0, 0)
    fb.rgb[1, 0] = (0, 0, 255)
    text = encode_characters(fb, "halfblock", "truecolor")
    assert "▀" in text and "38;2;252;0;0" in text and "48;2;0;0;252" in text


def test_view_caps_scaled_pixel_frames() -> None:
    view = _demo_view()
    w, h = view.pixel_size("kitty", 300, 100)
    assert w * h <= SCALED_MAX_PIXELS
    assert view.pixel_size("sixel", 30, 10) == (30 * 10, 10 * 20)
    assert view.pixel_size("braille", 30, 10) == (60, 40)
    for renderer in ("kitty", "iterm", "sixel"):
        assert view.frame(renderer, 20, 6).startswith("\x1b")


def test_unknown_pixel_renderer() -> None:
    with pytest.raises(ValueError):
        backends.encode_pixels(FrameBuffer.empty(2, 2), "nope", 1, 1)


# --- detection ----------------------------------------------------------------------


class _Stream(io.StringIO):
    def __init__(self, tty: bool, encoding: str = "utf-8") -> None:
        super().__init__()
        self._tty, self._encoding = tty, encoding

    def isatty(self) -> bool:
        return self._tty

    @property
    def encoding(self) -> str:  # type: ignore[override]
        return self._encoding


def _never(_: float) -> ProbeResult:
    return ProbeResult()


@pytest.mark.parametrize(
    ("env", "probe", "renderer"),
    [
        ({}, ProbeResult(kitty=True, answered=True), "kitty"),
        ({}, ProbeResult(sixel=True, answered=True), "sixel"),
        ({}, ProbeResult(answered=True), "braille"),
        ({"TERM_PROGRAM": "iTerm.app"}, ProbeResult(), "iterm"),
        ({"KITTY_WINDOW_ID": "3"}, ProbeResult(), "kitty"),  # no reply: trust the hint
        ({"KITTY_WINDOW_ID": "3"}, ProbeResult(answered=True), "braille"),  # replied: no
        ({"TERM": "foot"}, ProbeResult(sixel=True, answered=True), "sixel"),
        ({"WT_SESSION": "1"}, ProbeResult(answered=True), "braille"),
    ],
)
def test_detect_auto(env: dict[str, str], probe: ProbeResult, renderer: str) -> None:
    caps = detect(env=env, stream=_Stream(True), prober=lambda _: probe)
    assert caps.renderer == renderer
    assert caps.interactive


def test_detect_without_a_terminal_is_plain_ascii() -> None:
    caps = detect(env={"KITTY_WINDOW_ID": "1"}, stream=_Stream(False), prober=_never)
    assert (caps.renderer, caps.color, caps.reason) == ("ascii", "none", "not a terminal")


def test_detect_no_color_and_encoding() -> None:
    caps = detect(env={"NO_COLOR": "1"}, stream=_Stream(True), prober=_never)
    assert (caps.renderer, caps.color) == ("braille", "none")
    caps = detect(env={}, stream=_Stream(True, "cp1252"), prober=_never)
    assert caps.renderer == "ascii"


def test_detect_requested_and_cell_size() -> None:
    probe = ProbeResult(cell_pixels=(9, 18), answered=True)
    caps = detect("sixel", env={}, stream=_Stream(True), prober=lambda _: probe)
    assert (caps.renderer, caps.cell_pixels, caps.reason) == (
        "sixel",
        (9, 18),
        "requested",
    )
    caps = detect("halfblock", env={}, stream=_Stream(False))
    assert (caps.renderer, caps.color) == ("halfblock", "none")
    with pytest.raises(ValueError, match="unknown renderer"):
        detect("vga", env={}, stream=_Stream(True))


def test_detect_skips_probe_when_told() -> None:
    def boom(_: float) -> ProbeResult:
        raise AssertionError("probed")

    caps = detect(env={"TERM": "foot"}, stream=_Stream(True), probe=False, prober=boom)
    assert caps.renderer == "sixel"


def test_parse_replies() -> None:
    reply = "\x1b_Gi=31;OK\x1b\\\x1b[6;20;10t\x1b[?62;4;22c"
    assert parse_replies(reply) == ProbeResult(
        kitty=True, sixel=True, cell_pixels=(10, 20), answered=True
    )
    assert parse_replies("\x1b[?62;22c") == ProbeResult(answered=True)
    assert parse_replies("\x1b_Gi=31;ENOTSUPPORTED\x1b\\") == ProbeResult()
    assert parse_replies("\x1b[6;0;0t").cell_pixels is None


def test_probe_terminal_writes_queries_and_reads() -> None:
    written: list[str] = []
    result = probe_terminal(written.append, lambda timeout: "\x1b[?1;2;4c", timeout=0.01)
    assert written[0].startswith(KITTY_QUERY) and written[0].endswith("\x1b[c")
    assert result.sixel


@pytest.mark.parametrize(
    ("env", "tty", "mode"),
    [
        ({"COLORTERM": "truecolor"}, True, "truecolor"),
        ({"TERM": "xterm-256color"}, True, "256"),
        ({"TERM_PROGRAM": "Apple_Terminal"}, True, "256"),
        ({"COLORTERM": "truecolor", "NO_COLOR": "1"}, True, "none"),
        ({"COLORTERM": "truecolor"}, False, "none"),
    ],
)
def test_color_mode(env: dict[str, str], tty: bool, mode: str) -> None:
    assert color_mode(env, tty) == mode


# --- CLI ---------------------------------------------------------------------------


def test_cli_render_text_and_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from trustmesh.render3d import layout

    monkeypatch.setenv("TRUSTMESH_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(layout, "_MEMORY", type(layout._MEMORY)())
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["graph", "render", str(STARTER), "--cols", "60", "--rows", "16", "--yaw", "30"],
    )
    assert result.exit_code == 0, result.output
    assert "attack paths highlighted" in result.output
    assert "renderer ascii" in result.output
    assert list((tmp_path / "cache" / "layouts").glob("*.npy"))

    png = tmp_path / "f.png"
    result = runner.invoke(
        app, ["graph", "render", str(STARTER), "--out", str(png), "--size", "64x40"]
    )
    assert result.exit_code == 0, result.output
    assert _png_pixels(png.read_bytes()).shape == (40, 64, 3)

    txt = tmp_path / "f.txt"
    result = runner.invoke(
        app,
        [
            "graph",
            "render",
            str(STARTER),
            "--out",
            str(txt),
            "-r",
            "braille",
            "--no-cache",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "⠀" <= max(txt.read_text(encoding="utf-8")) <= "⣿"


def test_cli_render_spin_frames() -> None:
    result = CliRunner().invoke(
        app,
        [
            "graph",
            "render",
            str(STARTER),
            "--spin",
            "--frames",
            "2",
            "--cols",
            "30",
            "--rows",
            "8",
            "--no-cache",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "2 frames" in _plain(result.output)


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--renderer", "vga"], "choose one of"),
        (["--color", "neon"], "choose one of"),
        (["--labels", "some"], "choose one of"),
        (["--path", "tm-0000000000"], "no finding"),
        (["--out", "x.gif"], ".png image or a .txt"),
        (["--out", "x.png", "--size", "big"], "WIDTHxHEIGHT"),
        (["--out", "x.png", "--size", "2x2"], "between 16 and 8192"),
        (["--out", "x.txt", "--renderer", "kitty"], "a .txt frame uses"),
        (["--max-nodes", "3"], "at least 10"),
        (["--fps", "0"], "must be positive"),
        (["--zoom", "0"], "must be positive"),
        (["--spin"], "--spin needs a terminal"),
    ],
)
def test_cli_render_errors(
    args: list[str], message: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # monkeypatch restores the working directory; os.chdir leaked it to later tests.
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        app, ["graph", "render", str(STARTER), "--no-cache", *args]
    )
    assert result.exit_code != 0
    assert message in _plain(result.output)


def test_cli_render_without_numpy_names_the_extra(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys

    for name in [m for m in sys.modules if m.startswith("trustmesh.render3d")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "numpy", None)
    result = CliRunner().invoke(app, ["graph", "render", str(STARTER)])
    assert result.exit_code != 0
    assert "trustmesh[tui]" in _plain(result.output)


# --- audit regressions (1.5.1) --------------------------------------------------------


def test_spin_clears_what_the_last_frame_left(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    from trustmesh.cli import render as render_cli

    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    render_cli._spin(_demo_view(), "braille", "none", 30, 8, 1000.0, 2, True)
    text = out.getvalue().split(render_cli.ALT_SCREEN_OFF)[0]
    frames = text.split(render_cli.HOME)[1:]
    assert len(frames) == 2
    for frame in frames:
        lines = frame.split("\n")
        assert all(line.endswith(render_cli.CLEAR_LINE) for line in lines[:-1])
        assert render_cli.CLEAR_BELOW in lines[-1]


def test_wide_images_get_thicker_edges() -> None:
    from trustmesh.render3d.raster import line_width_for

    scene = scene_from_points([("a", RED), ("b", BLUE)], [(0, 1, BLUE)], radius=0.01)
    positions = np.array([[-1.0, 0.0, 0.0], [1.0, 0.0, 0.0]], dtype=np.float32)
    camera = Camera(yaw=0.0, pitch=0.0).fit(positions)
    thin = render_frame(scene, positions, camera, 400, 300, line_width=1)
    thick = render_frame(scene, positions, camera, 400, 300, line_width=3)
    assert (thick.coverage > 0.5).sum() > 2 * (thin.coverage > 0.5).sum()
    assert line_width_for(320, 200) == 1
    assert line_width_for(1600, 1000) == 3


def test_fog_does_not_darken_the_far_node_of_a_small_graph() -> None:
    scene = scene_from_points([("near", BLUE), ("far", RED)], radius=0.2)
    camera = Camera(yaw=0.0, pitch=0.0, distance=4.0)
    _, _, forward = camera.basis()
    positions = np.stack([-forward * 0.4 + [0.6, 0, 0], forward * 0.4 - [0.6, 0, 0]])
    fb = render_frame(
        scene, positions.astype(np.float32), camera, 200, 200, labels="none"
    )
    brightest_red = fb.rgb[..., 0][fb.coverage > 0.9].max()
    assert brightest_red > 0.8 * RED[0]


@pytest.mark.parametrize("bad", ["0", "-3", "5000"])
def test_cli_render_rejects_bad_cell_counts(bad: str) -> None:
    result = CliRunner().invoke(app, ["graph", "render", str(STARTER), "--rows", bad])
    assert result.exit_code != 0
    assert "between 4 and 2000 cells" in _plain(result.output)
