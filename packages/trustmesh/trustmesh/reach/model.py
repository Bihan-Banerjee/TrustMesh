"""Findings produced by the reachability and technique analysis.

An :class:`EscalationPath` is the central artifact of the whole tool: an ordered
chain of graph edges that takes a starting principal to administrative control,
with every edge carrying the exact statement provenance that permitted it. Phase
3 scores these; Phase 3 also turns them into human-readable narratives; Phase 4
simulates removing the statements they depend on.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from trustmesh.ir.edges import EdgeConfidence, PermissionEdge


class EscalationKind(StrEnum):
    """How the path ends in administrative control."""

    SELF_ESCALATION = "self-escalation"
    REACH_ADMIN = "reach-admin"


@dataclass(frozen=True)
class EscalationPath:
    """A concrete privilege-escalation path from a source principal."""

    source_id: str
    target_id: str
    kind: EscalationKind
    edges: tuple[PermissionEdge, ...]
    technique_ids: tuple[str, ...] = ()
    conditional: bool = False

    @property
    def length(self) -> int:
        return len(self.edges)

    def signature(self) -> tuple[str, ...]:
        """A stable identity for deduplication and golden comparison."""

        return tuple(f"{e.src}|{e.verb.value}|{e.dst}|{e.action}" for e in self.edges)


@dataclass(frozen=True)
class SensitiveAccess:
    """A controlled principal that can reach a sensitive resource."""

    source_id: str
    resource_arn: str
    sensitivity: str
    via: tuple[PermissionEdge, ...]
    access_edge: PermissionEdge
    conditional: bool = False


@dataclass
class AnalysisResult:
    """Everything the reachability pass found for one environment."""

    environment_id: str
    escalation_paths: list[EscalationPath] = field(default_factory=list)
    sensitive_access: list[SensitiveAccess] = field(default_factory=list)

    def paths_from(self, source_id: str) -> list[EscalationPath]:
        return [p for p in self.escalation_paths if p.source_id == source_id]


def path_confidence(edges: tuple[PermissionEdge, ...]) -> bool:
    """Return True if any edge in the chain is conditional (unproven)."""

    return any(e.confidence is EdgeConfidence.CONDITIONAL for e in edges)
