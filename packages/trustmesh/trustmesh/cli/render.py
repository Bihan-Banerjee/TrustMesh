"""``trustmesh graph render``: the graph in 3D, in the terminal.

numpy (the ``tui`` extra) is imported only when the command runs, so the rest of
the CLI works without it.
"""

from __future__ import annotations

import math
import shutil
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer
from rich.console import Console

if TYPE_CHECKING:
    from trustmesh.render3d.view import View

console = Console()
err = Console(stderr=True)

RENDERERS = ("auto", "kitty", "iterm", "sixel", "halfblock", "braille", "ascii")
COLORS = ("auto", "truecolor", "256", "none")
LABELS = ("path", "all", "none")

ALT_SCREEN_ON = "\x1b[?1049h\x1b[?25l\x1b[2J"
ALT_SCREEN_OFF = "\x1b[?25h\x1b[?1049l"
HOME = "\x1b[H"
CLEAR_LINE = "\x1b[K"
CLEAR_BELOW = "\x1b[J"


def _choice(value: str, options: tuple[str, ...], name: str) -> str:
    if value not in options:
        raise typer.BadParameter(f"choose one of: {', '.join(options)}", param_hint=name)
    return value


def _parse_size(value: str) -> tuple[int, int]:
    try:
        width, height = (int(part) for part in value.lower().split("x", 1))
    except ValueError:
        raise typer.BadParameter(
            "use WIDTHxHEIGHT, for example 1280x800", param_hint="--size"
        ) from None
    if not (16 <= width <= 8192 and 16 <= height <= 8192):
        raise typer.BadParameter(
            "each side must be between 16 and 8192 pixels", param_hint="--size"
        )
    return width, height


def render_command(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    path: str = typer.Option(
        None, "--path", "-p", help="highlight one finding (its tm-... id); default: all"
    ),
    renderer: str = typer.Option(
        "auto", "--renderer", "-r", help=f"one of: {', '.join(RENDERERS)}"
    ),
    color: str = typer.Option("auto", "--color", help=f"one of: {', '.join(COLORS)}"),
    cols: int = typer.Option(
        None, "--cols", help="width in cells (default: the terminal)"
    ),
    rows: int = typer.Option(
        None, "--rows", help="height in cells (default: the terminal)"
    ),
    spin: bool = typer.Option(False, "--spin", help="rotate the graph until Ctrl+C"),
    frames: int = typer.Option(
        None, "--frames", help="with --spin, stop after this many frames"
    ),
    fps: float = typer.Option(24.0, "--fps", help="with --spin, frames per second"),
    yaw: float = typer.Option(
        None, "--yaw", help="camera angle around the graph, degrees"
    ),
    pitch: float = typer.Option(None, "--pitch", help="camera tilt, degrees"),
    zoom: float = typer.Option(1.0, "--zoom", help="above 1 moves closer"),
    labels: str = typer.Option("path", "--labels", help=f"one of: {', '.join(LABELS)}"),
    seed: int = typer.Option(
        7, "--seed", help="layout seed; the same seed, the same picture"
    ),
    max_nodes: int = typer.Option(
        600, "--max-nodes", help="collapse larger graphs into grouped super-nodes"
    ),
    out: Path = typer.Option(
        None,
        "--out",
        "-o",
        help="write one frame to a file: .png (an image) or .txt (text)",
    ),
    size: str = typer.Option(
        "1280x800", "--size", help="with --out .png, the image size"
    ),
    cache: bool = typer.Option(True, "--cache/--no-cache", help="reuse cached layouts"),
) -> None:
    """Render the identity graph in 3D, in the terminal or to a file.

    Attack paths are bright, with a pulse that travels from the starting principal
    to the admin it reaches; everything else is dimmed. Edge colors say what an
    edge lets an attacker do (see the legend under the frame).
    """

    _choice(renderer, RENDERERS, "--renderer")
    _choice(color, COLORS, "--color")
    _choice(labels, LABELS, "--labels")
    if max_nodes < 10:
        raise typer.BadParameter("use at least 10", param_hint="--max-nodes")
    if fps <= 0:
        raise typer.BadParameter("must be positive", param_hint="--fps")
    for value, hint in ((cols, "--cols"), (rows, "--rows")):
        if value is not None and not 4 <= value <= 2000:
            raise typer.BadParameter("use between 4 and 2000 cells", param_hint=hint)
    if out is not None and out.suffix.lower() not in (".png", ".txt"):
        raise typer.BadParameter(
            "write a .png image or a .txt text frame", param_hint="--out"
        )

    try:
        from trustmesh.render3d import detect as detect_module
    except ImportError as exc:
        raise typer.BadParameter(str(exc), param_hint="graph render") from None

    view = _build_view(environment, path, labels, seed, max_nodes, cache)
    camera = view.camera
    if yaw is not None or pitch is not None:
        camera = camera.orbit(
            math.radians(yaw) - camera.yaw if yaw is not None else 0.0,
            math.radians(pitch) - camera.pitch if pitch is not None else 0.0,
        )
    if zoom <= 0:
        raise typer.BadParameter("must be positive", param_hint="--zoom")
    view.camera = camera.zoom(1.0 / zoom)

    if out is not None:
        _write_file(view, out, renderer, color, cols, rows, size)
        return

    caps = detect_module.detect(renderer)
    mode = caps.color if color == "auto" else color
    view.cell_pixels = caps.cell_pixels
    term = shutil.get_terminal_size((100, 32))
    width = cols or term.columns
    height = rows or max(8, term.lines - 3)

    if spin:
        if not caps.interactive and frames is None:
            raise typer.BadParameter(
                "--spin needs a terminal, or --frames", param_hint="--spin"
            )
        _spin(view, caps.renderer, mode, width, height, fps, frames, caps.interactive)
        return

    sys.stdout.write(view.frame(caps.renderer, width, height, color=mode))
    sys.stdout.write("\n")
    sys.stdout.flush()
    _legend(view, caps.renderer, caps.reason, mode != "none")


def _build_view(
    environment: Path,
    finding: str | None,
    labels: str,
    seed: int,
    max_nodes: int,
    cache: bool,
) -> View:
    from trustmesh.cli.main import load_environment
    from trustmesh.graph import build_graph, to_graphology
    from trustmesh.reach.analyzer import analyze_graph
    from trustmesh.render3d.layout import cache_dir
    from trustmesh.render3d.scene import build_scene, highlight_paths
    from trustmesh.render3d.view import View

    env = load_environment(environment)
    graph = build_graph(env)
    result = analyze_graph(env, graph)
    try:
        paths = highlight_paths(result, finding)
    except KeyError:
        known = sorted({p.finding_id() for p in result.escalation_paths})
        listing = ", ".join(known[:12]) + (" ..." if len(known) > 12 else "")
        raise typer.BadParameter(
            f"no finding {finding!r} in {env.environment_id}; findings: {listing or 'none'}",
            param_hint="--path",
        ) from None
    scene = build_scene(to_graphology(graph), paths, max_nodes=max_nodes)
    return View.of(
        scene,
        seed=seed,
        cache=cache_dir() if cache else None,
        labels=labels,  # type: ignore[arg-type]
    )


def _write_file(
    view: View,
    out: Path,
    renderer: str,
    color: str,
    cols: int | None,
    rows: int | None,
    size: str,
) -> None:
    if out.suffix.lower() == ".png":
        from trustmesh.render3d.backends import png_bytes

        width, height = _parse_size(size)
        out.write_bytes(png_bytes(view.image(width, height)))
        console.print(f"wrote {out} ({width}x{height})")
        return
    chosen = renderer if renderer in ("braille", "halfblock", "ascii") else "braille"
    if renderer not in ("auto", "braille", "halfblock", "ascii"):
        raise typer.BadParameter(
            "a .txt frame uses braille, halfblock, or ascii", param_hint="--renderer"
        )
    mode = "none" if color == "auto" else color
    text = view.frame(chosen, cols or 100, rows or 32, color=mode)  # type: ignore[arg-type]
    out.write_text(text + "\n", encoding="utf-8")
    console.print(f"wrote {out} ({chosen}, {cols or 100}x{rows or 32} cells)")


def _spin(
    view: View,
    renderer: str,
    mode: Any,
    cols: int,
    rows: int,
    fps: float,
    frames: int | None,
    interactive: bool,
) -> None:
    interval = 1.0 / fps
    step = math.tau / (fps * 12)  # one turn every 12 seconds
    out = sys.stdout
    if interactive:
        out.write(ALT_SCREEN_ON)
    start = time.monotonic()
    count = 0
    try:
        while frames is None or count < frames:
            began = time.monotonic()
            frame = view.frame(renderer, cols, rows, color=mode, time=began - start)
            if interactive and renderer in ("braille", "halfblock", "ascii"):
                # Clear what the previous frame left past each line's end, and below.
                frame = frame.replace("\n", CLEAR_LINE + "\n") + CLEAR_LINE + CLEAR_BELOW
            out.write(HOME + frame if interactive else frame + "\n")
            out.flush()
            view.camera = view.camera.orbit(step)
            count += 1
            if interactive:
                time.sleep(max(0.0, interval - (time.monotonic() - began)))
    except KeyboardInterrupt:
        pass
    finally:
        if interactive:
            out.write(ALT_SCREEN_OFF)
            out.flush()
    elapsed = max(time.monotonic() - start, 1e-9)
    console.print(f"{count} frames, {count / elapsed:.1f} fps ({renderer})")


def _legend(view: View, renderer: str, reason: str, colored: bool) -> None:
    from rich.text import Text

    from trustmesh.render3d import palette

    scene = view.scene
    line = Text()
    for label, (r, g, b) in palette.LEGEND:
        line.append(
            "━━ " if colored else "-- ", style=f"rgb({r},{g},{b})" if colored else ""
        )
        line.append(f"{label}  ")
    console.print(line, highlight=False)
    shown = f"{scene.node_count} nodes, {scene.edge_count} edges"
    if scene.meta.get("collapsed"):
        shown += f" ({scene.meta['collapsed']} more collapsed into groups)"
    paths = f"{len(scene.paths)} attack path{'s' if len(scene.paths) != 1 else ''} highlighted"
    console.print(
        f"[dim]{shown}; {paths}; renderer {renderer} ({reason})[/dim]", highlight=False
    )
