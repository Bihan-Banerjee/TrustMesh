"""SVG snapshot comparison for the TUI (in place of pytest-textual-snapshot).

A snapshot is Textual's own SVG screenshot of the app with the random id Rich
puts in every class name removed, so files written by pytest-textual-snapshot
compare equal. ``pytest tests/tui --snapshot-update`` (or
``TRUSTMESH_UPDATE_SNAPSHOTS=1``) rewrites them; review the diff before keeping it.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import pytest

SNAPSHOT_DIR = Path(__file__).resolve().parent / "__snapshots__"
UPDATE_ENV = "TRUSTMESH_UPDATE_SNAPSHOTS"
_UNIQUE_ID = re.compile(r"\bterminal-\d+-([\w-]+)")


def normalize_svg(svg: str) -> str:
    """Drop the per-export id and normalize line endings."""

    return _UNIQUE_ID.sub(r"terminal-\1", svg.replace("\r\n", "\n"))


def snapshot_path(request: pytest.FixtureRequest) -> Path:
    module = Path(str(request.node.path)).stem
    return SNAPSHOT_DIR / module / f"{request.node.name}.svg"


def updating(config: pytest.Config) -> bool:
    return bool(config.getoption("--snapshot-update", default=False)) or (
        os.environ.get(UPDATE_ENV) == "1"
    )


def make_compare(request: pytest.FixtureRequest, out_dir: Path) -> Callable[..., bool]:
    def compare(
        app: Any,
        press: Iterable[str] = (),
        terminal_size: tuple[int, int] = (80, 24),
    ) -> bool:
        from textual._doc import take_svg_screenshot

        actual = normalize_svg(
            take_svg_screenshot(app=app, press=press, terminal_size=terminal_size)
        )
        path = snapshot_path(request)
        if updating(request.config):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(actual, encoding="utf-8", newline="\n")
            return True
        if not path.exists():
            pytest.fail(f"no snapshot at {path}; run pytest with --snapshot-update")
        expected = normalize_svg(path.read_text(encoding="utf-8"))
        if expected == actual:
            return True
        written = out_dir / path.name
        written.write_text(actual, encoding="utf-8", newline="\n")
        pytest.fail(
            f"{path.name} differs from the stored snapshot; the new render is at "
            f"{written} (rerun with --snapshot-update to accept it)"
        )

    return compare
