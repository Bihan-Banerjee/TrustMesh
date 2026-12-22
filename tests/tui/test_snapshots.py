"""SVG snapshots of every view (pytest-textual-snapshot).

Update them on purpose with ``pytest tests/tui --snapshot-update`` and review the
diff; the 3D canvas uses a fixed seed, so frames are deterministic.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tests.tui.conftest import STARTER
from trustmesh.tui.app import SCREENS, TrustMeshApp, screen_key
from trustmesh.tui.source import FileSource
from trustmesh.views import build_view

pytest.importorskip("pytest_textual_snapshot")


@pytest.mark.parametrize(
    ("key", "pane_id"), [(screen_key(i), s[0]) for i, s in enumerate(SCREENS, 1)]
)
def test_view_snapshot(snap_compare: Any, key: str, pane_id: str, tmp_path: Path) -> None:
    source = FileSource(STARTER)
    app = TrustMeshApp(
        source,
        build_view(source.report()),
        timeline=source.timeline("starter-org"),
        pulse=False,
        export_dir=tmp_path,
    )
    # A stable title: the source label holds an OS-specific path.
    app.title = "TrustMesh: starter-org"
    assert snap_compare(app, press=[key, "_"], terminal_size=(130, 40))
