from __future__ import annotations

import asyncio
import functools
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("textual")

from tests.tui.snapshots import make_compare
from trustmesh.tui.source import FileSource
from trustmesh.views import ReportView, build_view

ROOT = Path(__file__).resolve().parents[2]
STARTER = ROOT / "scenarios" / "starter-org" / "environment.json"


@pytest.fixture(scope="session")
def starter_report() -> dict[str, Any]:
    return FileSource(STARTER).report()


@pytest.fixture
def starter_view(starter_report: dict[str, Any]) -> ReportView:
    return build_view(starter_report)


def pilot(fn: Callable[..., Coroutine[Any, Any, None]]) -> Callable[..., None]:
    """Run an async pilot test without a pytest asyncio plugin."""

    @functools.wraps(fn)
    def run(*args: Any, **kwargs: Any) -> None:
        asyncio.run(fn(*args, **kwargs))

    return run


@pytest.fixture
def snap_compare(
    request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Callable[..., bool]:
    # Snapshots are stored in color; a NO_COLOR in the caller's shell would
    # render them grayscale and fail every comparison.
    monkeypatch.delenv("NO_COLOR", raising=False)
    return make_compare(request, tmp_path)
