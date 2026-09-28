"""Build a timeline and drift diffs from a sequence of snapshots."""

from __future__ import annotations

from trustmesh.graph.builder import build_graph
from trustmesh.graph.export import to_graphology
from trustmesh.reach.analyzer import admin_ids, analyze_graph
from trustmesh.reach.report import scored_findings_to_dict
from trustmesh.risk import score_paths, score_severity_counts
from trustmesh.snapshots.model import Snapshot, SnapshotDiff, TimelinePoint


def diff_snapshots(previous: Snapshot, current: Snapshot) -> SnapshotDiff:
    """Compute which escalation paths appeared or closed between two snapshots."""

    prev_sigs = _signatures(previous)
    curr_sigs = _signatures(current)
    return SnapshotDiff(
        from_at=previous.captured_at,
        to_at=current.captured_at,
        added_paths=tuple(sorted(curr_sigs - prev_sigs)),
        removed_paths=tuple(sorted(prev_sigs - curr_sigs)),
    )


def build_timeline(snapshots: list[Snapshot]) -> list[TimelinePoint]:
    """Analyze each snapshot and annotate it with drift from the previous one."""

    points: list[TimelinePoint] = []
    previous: Snapshot | None = None
    for snapshot in snapshots:
        env = snapshot.environment
        graph = build_graph(env)
        admins = admin_ids(env)
        result = analyze_graph(env, graph)
        scored = score_paths(graph, env, result, admins.__contains__)

        added = removed = 0
        if previous is not None:
            drift = diff_snapshots(previous, snapshot)
            added, removed = drift.added, drift.removed

        points.append(
            TimelinePoint(
                captured_at=snapshot.captured_at,
                escalation_paths=len(result.escalation_paths),
                severity_counts=score_severity_counts(scored),
                findings=scored_findings_to_dict(env.environment_id, scored)["findings"],
                graph=to_graphology(graph),
                added=added,
                removed=removed,
            )
        )
        previous = snapshot
    return points


def _signatures(snapshot: Snapshot) -> set[tuple[str, ...]]:
    from trustmesh.reach import analyze

    result = analyze(snapshot.environment)
    return {path.signature() for path in result.escalation_paths}
