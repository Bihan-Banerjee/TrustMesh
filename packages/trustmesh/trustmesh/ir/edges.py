"""Graph edge vocabulary.

Edges are produced by the graph builder from evaluated policies, not ingested.
They live in the IR package because the edge verb set is part of the canonical
schema that the reachability engine, technique matchers, and UI all agree on.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from trustmesh.ir.models import StrictModel


class EdgeVerb(StrEnum):
    """What one identity can do to another node.

    The verb set is deliberately small and semantic. Technique matchers phrase
    escalation patterns in terms of these verbs, so adding a new AWS action maps
    it to an existing verb rather than inventing a new edge type.
    """

    CAN_ASSUME = "can-assume"
    CAN_ACCESS = "can-access"
    CAN_MODIFY_POLICY_OF = "can-modify-policy-of"
    CAN_PASS_ROLE = "can-pass-role"
    CAN_CREATE_CREDENTIAL = "can-create-credential"
    CAN_ATTACH_POLICY_TO = "can-attach-policy-to"
    CAN_RUN_AS = "can-run-as"
    MEMBER_OF = "member-of"


class EdgeConfidence(StrEnum):
    """How firmly TrustMesh believes an edge holds.

    PROVEN edges were granted with no gating condition, or with conditions the
    evaluator could fully evaluate to true. CONDITIONAL edges depend on a
    condition that could not be proven (for example an unsupported operator or a
    runtime value), so they are reported but scored with lower confidence.
    """

    PROVEN = "proven"
    CONDITIONAL = "conditional"


class StatementRef(StrictModel):
    """A pointer back to the exact statement that granted an edge."""

    policy_id: str
    sid: str
    kind: str = Field(description="the PolicyKind value of the granting document")


class PermissionEdge(StrictModel):
    """A directed edge in the identity-resource graph, with full provenance."""

    src: str = Field(description="source identity id")
    dst: str = Field(description="destination identity id or resource arn")
    verb: EdgeVerb
    action: str = Field(description="the concrete AWS action that grants this edge")
    confidence: EdgeConfidence = EdgeConfidence.PROVEN
    granted_by: list[StatementRef] = Field(default_factory=list)
    gating_conditions: list[str] = Field(
        default_factory=list,
        description="human-readable conditions that gate this edge, if any",
    )
