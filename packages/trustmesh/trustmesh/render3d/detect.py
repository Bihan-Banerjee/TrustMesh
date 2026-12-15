"""Work out what the terminal can show, and pick a renderer for it.

Detection runs in two steps:

1. **Hints from the environment.** These are cheap and never touch the terminal:
   ``KITTY_WINDOW_ID`` or ``TERM=xterm-kitty`` (kitty), ``TERM_PROGRAM``
   (iTerm2, WezTerm, ghostty), ``COLORTERM`` (truecolor), ``NO_COLOR``, the output
   encoding, and whether output is a terminal at all.
2. **An active probe**, only on an interactive terminal where the hints leave
   pixel graphics open. It sends a kitty graphics query and a DA1 request, then
   reads the replies for up to a short timeout. A kitty "OK" means the kitty
   protocol works; attribute 4 in the DA1 reply means Sixel. It also asks for the
   cell size in pixels (CSI 16 t), so Sixel frames match the cells. Windows
   consoles are not probed: reading replies needs a POSIX terminal.

With no terminal (a pipe, a file, CI logs) the choice is ``ascii`` with no color,
so output is stable text.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TextIO

from trustmesh.render3d.backends import (
    ALL_BACKENDS,
    DEFAULT_CELL_SIZE,
    ColorMode,
    RendererName,
)

PROBE_TIMEOUT = 0.15  # seconds
KITTY_QUERY = "\x1b_Gi=31,s=1,v=1,a=q,t=d,f=24;AAAA\x1b\\"
CELL_SIZE_QUERY = "\x1b[16t"
DA1_QUERY = "\x1b[c"

_KITTY_OK = re.compile(r"\x1b_Gi=31;OK")
_DA1 = re.compile(r"\x1b\[\?([0-9;]*)c")
_CELL = re.compile(r"\x1b\[6;(\d+);(\d+)t")


@dataclass(frozen=True)
class Capabilities:
    """What the terminal can do, and the renderer chosen for it."""

    renderer: RendererName
    color: ColorMode
    interactive: bool
    unicode: bool
    cell_pixels: tuple[int, int]
    reason: str


@dataclass(frozen=True)
class ProbeResult:
    kitty: bool = False
    sixel: bool = False
    cell_pixels: tuple[int, int] | None = None
    answered: bool = False  # the DA1 reply arrived, so the other answers are final


def color_mode(env: Mapping[str, str], interactive: bool) -> ColorMode:
    if env.get("NO_COLOR") or not interactive:
        return "none"
    colorterm = env.get("COLORTERM", "").lower()
    if colorterm in {"truecolor", "24bit"} or env.get("WT_SESSION"):
        return "truecolor"
    term_program = env.get("TERM_PROGRAM", "")
    if term_program in {"iTerm.app", "WezTerm", "vscode", "ghostty", "Apple_Terminal"}:
        return "truecolor" if term_program != "Apple_Terminal" else "256"
    if env.get("KITTY_WINDOW_ID") or "kitty" in env.get("TERM", ""):
        return "truecolor"
    if "256color" in env.get("TERM", ""):
        return "256"
    if sys.platform == "win32":
        return "truecolor"  # Windows 10+ consoles take 24-bit color
    return "256"


def hinted_graphics(env: Mapping[str, str]) -> RendererName | None:
    """A pixel protocol the environment names outright, if any."""

    term = env.get("TERM", "")
    program = env.get("TERM_PROGRAM", "")
    if env.get("KITTY_WINDOW_ID") or term == "xterm-kitty" or program == "ghostty":
        return "kitty"
    if program in {"iTerm.app", "WezTerm"}:
        return "iterm"
    if "sixel" in term or term.startswith(("mlterm", "foot", "yaft")):
        return "sixel"
    return None


def parse_replies(text: str) -> ProbeResult:
    """Read the kitty, DA1, and cell-size replies out of whatever came back."""

    kitty = bool(_KITTY_OK.search(text))
    da1 = _DA1.search(text)
    sixel = bool(da1) and "4" in (da1.group(1).split(";") if da1 else [])
    cell = _CELL.search(text)
    cell_pixels = None
    if cell:
        height, width = int(cell.group(1)), int(cell.group(2))
        if width > 0 and height > 0:
            cell_pixels = (width, height)
    return ProbeResult(
        kitty=kitty, sixel=sixel, cell_pixels=cell_pixels, answered=da1 is not None
    )


def probe_terminal(
    write: Callable[[str], None],
    read: Callable[[float], str],
    timeout: float = PROBE_TIMEOUT,
) -> ProbeResult:
    """Ask the terminal about graphics. ``read(timeout)`` returns what arrived.

    The DA1 request goes last: every terminal answers it, so its reply marks the
    end of the answers.
    """

    write(KITTY_QUERY + CELL_SIZE_QUERY + DA1_QUERY)
    return parse_replies(read(timeout))


def _posix_probe(timeout: float) -> ProbeResult:  # pragma: no cover - needs a tty
    if sys.platform == "win32":
        return ProbeResult()
    import select
    import termios
    import tty

    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)

        def write(text: str) -> None:
            sys.stdout.write(text)
            sys.stdout.flush()

        def read(limit: float) -> str:
            chunks = []
            import time

            deadline = time.monotonic() + limit
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                ready, _, _ = select.select([fd], [], [], remaining)
                if not ready:
                    break
                chunk = os.read(fd, 1024).decode("latin-1")
                chunks.append(chunk)
                if _DA1.search("".join(chunks)):
                    break
            return "".join(chunks)

        return probe_terminal(write, read, timeout)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def detect(
    requested: str = "auto",
    *,
    env: Mapping[str, str] | None = None,
    stream: TextIO | None = None,
    probe: bool = True,
    prober: Callable[[float], ProbeResult] | None = None,
) -> Capabilities:
    """Choose a renderer: ``requested`` if not ``auto``, else the best available."""

    env = os.environ if env is None else env
    stream = stream or sys.stdout
    interactive = bool(getattr(stream, "isatty", lambda: False)())
    encoding = (getattr(stream, "encoding", None) or "").lower()
    unicode = "utf" in encoding
    color = color_mode(env, interactive)

    if requested != "auto":
        if requested not in ALL_BACKENDS:
            raise ValueError(
                f"unknown renderer {requested!r}; choose auto or one of {', '.join(ALL_BACKENDS)}"
            )
        cell = DEFAULT_CELL_SIZE
        if requested in ("sixel", "kitty", "iterm") and interactive and probe:
            cell = _probe_safely(prober).cell_pixels or cell
        return Capabilities(
            requested,
            color if interactive else "none",
            interactive,
            unicode,
            cell,
            "requested",
        )

    if not interactive:
        return Capabilities(
            "ascii", "none", False, unicode, DEFAULT_CELL_SIZE, "not a terminal"
        )

    hinted = hinted_graphics(env)
    result = ProbeResult()
    if probe and (hinted is None or hinted == "sixel" or hinted == "kitty"):
        result = _probe_safely(prober)
    cell = result.cell_pixels or DEFAULT_CELL_SIZE
    if env.get("NO_COLOR"):
        renderer: RendererName = "braille" if unicode else "ascii"
        return Capabilities(renderer, "none", True, unicode, cell, "NO_COLOR is set")
    if result.kitty:
        return Capabilities(
            "kitty", color, True, unicode, cell, "kitty graphics answered"
        )
    if hinted == "iterm":
        return Capabilities(
            "iterm", color, True, unicode, cell, f"TERM_PROGRAM={env.get('TERM_PROGRAM')}"
        )
    if result.sixel:
        return Capabilities(
            "sixel", color, True, unicode, cell, "the terminal reports Sixel"
        )
    if hinted is not None and not result.answered:
        # No probe, or no reply in time (a slow link): trust the environment.
        return Capabilities(hinted, color, True, unicode, cell, "environment hint")
    if unicode:
        return Capabilities("braille", color, True, unicode, cell, "unicode text cells")
    return Capabilities("ascii", color, True, unicode, cell, "the encoding is not UTF-8")


def _probe_safely(prober: Callable[[float], ProbeResult] | None) -> ProbeResult:
    if prober is not None:
        return prober(PROBE_TIMEOUT)
    if sys.platform == "win32" or not sys.stdin.isatty():
        return ProbeResult()
    try:
        return _posix_probe(PROBE_TIMEOUT)
    except (OSError, ImportError, ValueError):  # pragma: no cover - platform specific
        return ProbeResult()
