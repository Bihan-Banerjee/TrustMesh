"""Tests for temporal snapshots, drift diffing, and the timeline."""

from __future__ import annotations

from pathlib import Path

from trustmesh.snapshots import (
    build_starter_history,
    build_timeline,
    diff_snapshots,
)
from trustmesh.store import Database, list_snapshots, save_snapshot


def test_history_has_growing_attack_surface() -> None:
    timeline = build_timeline(build_starter_history())
    paths = [point.escalation_paths for point in timeline]
    # The surface grows monotonically as risky permissions are added over time.
    assert paths == sorted(paths)
    assert paths[0] == 0
    assert paths[-1] == 6


def test_diff_reports_added_paths() -> None:
    snapshots = build_starter_history()
    drift = diff_snapshots(snapshots[0], snapshots[1])
    assert drift.added >= 1
    assert drift.removed == 0
    assert drift.net == drift.added


def test_timeline_annotates_drift() -> None:
    timeline = build_timeline(build_starter_history())
    assert timeline[0].added == 0
    assert any(point.added > 0 for point in timeline[1:])


def test_snapshot_store_roundtrip(tmp_path: Path) -> None:
    db = Database(url=f"sqlite:///{tmp_path / 'snap.db'}")
    for snapshot in build_starter_history():
        save_snapshot(db, snapshot.environment)
    stored = list_snapshots(db, "starter-org")
    assert len(stored) == 4
    # Ordered by capture time.
    stamps = [env.captured_at for env in stored]
    assert stamps == sorted(stamps)
