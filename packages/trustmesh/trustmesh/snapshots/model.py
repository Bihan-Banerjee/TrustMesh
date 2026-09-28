"""Temporal snapshot model and drift diffing.

A snapshot is an environment captured at a point in time. Comparing consecutive
snapshots by escalation-path signature yields the drift: which attack paths
appeared and which were closed between two captures. This is the data behind the
time-travel timeline in the UI and the ``trustmesh timeline`` command.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from trustmesh.ir.models import Environment


@dataclass(frozen=True)
class Snapshot:
    """An environment captured at a point in time."""

    environment_id: str
    captured_at: str
    environment: Environment


@dataclass(frozen=True)
class SnapshotDiff:
    """The change in escalation paths between two snapshots."""

    from_at: str
    to_at: str
    added_paths: tuple[tuple[str, ...], ...] = ()
    removed_paths: tuple[tuple[str, ...], ...] = ()

    @property
    def added(self) -> int:
        return len(self.added_paths)

    @property
    def removed(self) -> int:
        return len(self.removed_paths)

    @property
    def net(self) -> int:
        return self.added - self.removed


@dataclass
class TimelinePoint:
    """One point on the attack-surface timeline."""

    captured_at: str
    escalation_paths: int
    severity_counts: dict[str, int]
    findings: list[dict[str, Any]] = field(default_factory=list)
    graph: dict[str, Any] = field(default_factory=dict)
    added: int = 0
    removed: int = 0
