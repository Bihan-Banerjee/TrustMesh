"""Compute attack-surface drift between two environments and raise alerts."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from trustmesh.ir.models import Environment
from trustmesh.risk.model import ScoredPath
from trustmesh.risk.scoring import score_environment
from trustmesh.suppress import Suppressions, apply


@dataclass(frozen=True)
class PathSummary:
    """A compact description of one escalation path, for alert payloads."""

    finding_id: str
    fingerprint: str
    severity: str
    risk_score: float
    source: str
    target: str
    techniques: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "fingerprint": self.fingerprint,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "source": self.source,
            "target": self.target,
            "techniques": list(self.techniques),
        }


@dataclass
class DriftAlert:
    """What changed in an environment's attack surface since the baseline."""

    environment_id: str
    new_paths: list[PathSummary] = field(default_factory=list)
    resolved_path_ids: list[str] = field(default_factory=list)
    total_paths: int = 0
    suppressed: int = 0

    @property
    def has_new(self) -> bool:
        return bool(self.new_paths)

    @property
    def max_new_severity(self) -> str | None:
        order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        if not self.new_paths:
            return None
        return max(self.new_paths, key=lambda p: order.get(p.severity, 0)).severity

    def to_dict(self) -> dict[str, Any]:
        return {
            "environment_id": self.environment_id,
            "new_paths": [p.to_dict() for p in self.new_paths],
            "resolved_path_ids": list(self.resolved_path_ids),
            "total_paths": self.total_paths,
            "suppressed": self.suppressed,
            "max_new_severity": self.max_new_severity,
        }


def _summary(scored: ScoredPath) -> PathSummary:
    return PathSummary(
        finding_id=scored.path.finding_id(),
        fingerprint=scored.path.fingerprint(),
        severity=scored.severity.value,
        risk_score=scored.risk_score,
        source=scored.path.source_id,
        target=scored.path.target_id,
        techniques=scored.path.technique_ids,
    )


def detect_drift(
    baseline: Environment,
    current: Environment,
    suppressions: Suppressions | None = None,
) -> DriftAlert:
    """Compare two environments and report which escalation paths changed.

    New paths that an active suppression accepts raise no alert; they are counted
    in ``suppressed``.
    """

    _, base_scored = score_environment(baseline)
    _, curr_scored = score_environment(current)
    applied = apply(curr_scored, suppressions)
    accepted = {s.path.fingerprint() for s, _ in applied.suppressed}

    # Compared by fingerprint, so a reworded policy is not a new path.
    base_by_fp = {s.path.fingerprint(): s for s in base_scored}
    curr_by_fp = {s.path.fingerprint(): s for s in curr_scored}

    new_paths = [
        _summary(s)
        for fp, s in curr_by_fp.items()
        if fp not in base_by_fp and fp not in accepted
    ]
    new_paths.sort(key=lambda p: -p.risk_score)
    resolved = sorted(
        s.path.finding_id() for fp, s in base_by_fp.items() if fp not in curr_by_fp
    )

    return DriftAlert(
        environment_id=current.environment_id,
        new_paths=new_paths,
        resolved_path_ids=resolved,
        total_paths=len(curr_scored),
        suppressed=len(applied.suppressed),
    )


def monitor_environment(
    baseline: Environment,
    current: Environment,
    notifiers: Iterable[Any] = (),
    suppressions: Suppressions | None = None,
) -> DriftAlert:
    """Detect drift and push an alert to each notifier when new paths appear."""

    alert = detect_drift(baseline, current, suppressions)
    if alert.has_new:
        for notifier in notifiers:
            notifier.notify(alert)
    return alert
