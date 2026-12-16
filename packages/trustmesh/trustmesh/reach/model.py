"""Findings produced by the reachability and technique analysis.

An :class:`EscalationPath` is the central artifact of the whole tool: an ordered
chain of graph edges that takes a starting principal to administrative control,
with every edge carrying the exact statement provenance that permitted it. Phase
3 scores these; Phase 3 also turns them into human-readable narratives; Phase 4
simulates removing the statements they depend on.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum

from trustmesh.ir.edges import EdgeConfidence, PermissionEdge


def compute_finding_id(signature: Sequence[str]) -> str:
    """Return a stable, short id for a finding derived from its edge signature.

    The id is deterministic across runs and machines (it depends only on the
    chain of edges), so it can be printed by ``trustmesh analyze``, quoted in a
    ticket, and passed back to ``trustmesh explain`` to recover the same path.
    """

    digest = hashlib.sha1("\n".join(signature).encode("utf-8")).hexdigest()
    return f"tm-{digest[:10]}"


FINGERPRINT_VERSION = 1


def compute_fingerprint(
    nodes: Sequence[str], verbs: Sequence[str], techniques: Sequence[str]
) -> str:
    """A stable fingerprint of a finding's canonical path.

    It covers the nodes the path visits, the edge verbs between them, and the
    techniques, and nothing else: not the concrete action, the granting statement,
    the score, or the narrative. So a finding keeps its fingerprint when a policy is
    reworded or a score is tuned, which is what baselines and suppressions need.
    ``finding_id`` (which includes the action) stays the short display id.
    """

    canonical = json.dumps(
        {
            "v": FINGERPRINT_VERSION,
            "nodes": list(nodes),
            "verbs": list(verbs),
            "techniques": sorted(set(techniques)),
        },
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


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

    def finding_id(self) -> str:
        """Stable short id for this path (see :func:`compute_finding_id`)."""

        return compute_finding_id(self.signature())

    def fingerprint(self) -> str:
        """Stable fingerprint of the canonical path (see :func:`compute_fingerprint`)."""

        nodes = [self.source_id, *(e.dst for e in self.edges)]
        return compute_fingerprint(
            nodes, [e.verb.value for e in self.edges], self.technique_ids
        )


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
