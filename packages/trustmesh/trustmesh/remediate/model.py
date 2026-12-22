"""Remediation model: concrete policy edits, recommendations, and plans.

A remediation is always a specific, applicable change to a named statement, never
a vague "reduce permissions". The three edit kinds cover the concrete fixes the
recommender proposes:

- remove-statement: drop the statement that grants the escalation edge,
- remove-action: drop one over-broad action from a statement that lists several,
- scope-resource: replace a ``Resource: "*"`` with specific ARNs.

Every recommendation names the exact policy id and statement sid, so it can be
applied by hand or emitted as a diff artifact.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class EditKind(StrEnum):
    REMOVE_STATEMENT = "remove-statement"
    REMOVE_ACTION = "remove-action"
    SCOPE_RESOURCE = "scope-resource"


@dataclass(frozen=True)
class PolicyEdit:
    """A single concrete change to one statement."""

    kind: EditKind
    policy_id: str
    sid: str
    action: str | None = None
    resources: tuple[str, ...] = ()

    def describe(self) -> str:
        if self.kind is EditKind.REMOVE_STATEMENT:
            return f"remove statement Sid {self.sid} from {self.policy_id}"
        if self.kind is EditKind.REMOVE_ACTION:
            return f"remove action {self.action} from statement Sid {self.sid} in {self.policy_id}"
        scoped = ", ".join(self.resources)
        return f"scope statement Sid {self.sid} in {self.policy_id} to [{scoped}]"


@dataclass(frozen=True)
class Recommendation:
    """A recommended fix for one finding."""

    source_id: str
    finding_signature: tuple[str, ...]
    technique_id: str
    edit: PolicyEdit
    rationale: str
    coverage: int = 1  # how many escalation paths this edit is expected to break
    unused: bool = False  # the grant was not used in the observed usage window


@dataclass(frozen=True)
class SimulationResult:
    """Measured before and after of applying one or more edits."""

    edits: tuple[PolicyEdit, ...]
    paths_before: int
    paths_after: int
    eliminated_signatures: tuple[tuple[str, ...], ...]
    sources_before: int
    sources_after: int
    sensitive_before: int
    sensitive_after: int

    @property
    def paths_eliminated(self) -> int:
        return self.paths_before - self.paths_after

    @property
    def reduction_pct(self) -> float:
        if self.paths_before == 0:
            return 0.0
        return round(100.0 * self.paths_eliminated / self.paths_before, 1)


@dataclass(frozen=True)
class RemediationStep:
    """One edit in a plan, with the cumulative simulation after applying it."""

    edit: PolicyEdit
    rationale: str
    result: SimulationResult


@dataclass
class RemediationPlan:
    """An ordered set of edits that drives escalation paths down."""

    environment_id: str
    initial_paths: int
    final_paths: int
    steps: list[RemediationStep] = field(default_factory=list)

    @property
    def paths_eliminated(self) -> int:
        return self.initial_paths - self.final_paths

    @property
    def reduction_pct(self) -> float:
        if self.initial_paths == 0:
            return 0.0
        return round(100.0 * self.paths_eliminated / self.initial_paths, 1)
