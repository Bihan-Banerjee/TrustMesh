"""Temporal snapshots, drift diffing, and the attack-surface timeline."""

from __future__ import annotations

from trustmesh.snapshots.history import HISTORIES, build_starter_history
from trustmesh.snapshots.model import Snapshot, SnapshotDiff, TimelinePoint
from trustmesh.snapshots.timeline import build_timeline, diff_snapshots

__all__ = [
    "HISTORIES",
    "Snapshot",
    "SnapshotDiff",
    "TimelinePoint",
    "build_starter_history",
    "build_timeline",
    "diff_snapshots",
]
