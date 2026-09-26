"""Tests for the risk scoring and confidence engines."""

from __future__ import annotations

import pytest

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.ir.edges import EdgeConfidence, EdgeVerb, PermissionEdge, StatementRef
from trustmesh.reach.model import EscalationKind, EscalationPath
from trustmesh.risk import RiskWeights, Severity, confidence_for, score_environment
from trustmesh.risk.model import severity_for

ALICE = "arn:aws:iam::111122223333:user/alice"
CI = "arn:aws:iam::111122223333:role/ci-deployer"
ADMIN = "arn:aws:iam::111122223333:role/admin"


@pytest.fixture(scope="module")
def scored():  # type: ignore[no-untyped-def]
    _, scored = score_environment(build_starter_org())
    return scored


def test_all_scores_in_range(scored) -> None:  # type: ignore[no-untyped-def]
    for item in scored:
        assert 0.0 <= item.risk_score <= 100.0
        assert 0.0 <= item.confidence <= 1.0


def test_admin_escalations_are_critical(scored) -> None:  # type: ignore[no-untyped-def]
    assert scored
    assert all(item.severity is Severity.CRITICAL for item in scored)


def test_findings_are_sorted_by_risk_desc(scored) -> None:  # type: ignore[no-untyped-def]
    risks = [item.risk_score for item in scored]
    assert risks == sorted(risks, reverse=True)


def test_shorter_path_scores_at_least_as_high(scored) -> None:  # type: ignore[no-untyped-def]
    # ci-deployer reaches admin in one hop; alice needs two. The one-hop finding
    # should score at least as high, all else equal, because it is easier.
    ci_best = max(s.risk_score for s in scored if s.path.source_id == CI)
    alice_reach = max(
        s.risk_score
        for s in scored
        if s.path.source_id == ALICE and s.path.kind is EscalationKind.REACH_ADMIN
    )
    assert ci_best >= alice_reach


def test_severity_thresholds() -> None:
    assert severity_for(90) is Severity.CRITICAL
    assert severity_for(60) is Severity.HIGH
    assert severity_for(30) is Severity.MEDIUM
    assert severity_for(10) is Severity.LOW


def test_confidence_drops_with_conditional_edges() -> None:
    proven_edge = PermissionEdge(
        src=ALICE,
        dst=ADMIN,
        verb=EdgeVerb.CAN_ASSUME,
        action="sts:AssumeRole",
        confidence=EdgeConfidence.PROVEN,
        granted_by=[StatementRef(policy_id="p", sid="S", kind="trust")],
    )
    conditional_edge = PermissionEdge(
        src=ALICE,
        dst=ADMIN,
        verb=EdgeVerb.CAN_ASSUME,
        action="sts:AssumeRole",
        confidence=EdgeConfidence.CONDITIONAL,
        gating_conditions=["StringEquals aws:PrincipalOrgID in [o-1] (unproven)"],
    )
    proven_path = EscalationPath(
        source_id=ALICE,
        target_id=ADMIN,
        kind=EscalationKind.REACH_ADMIN,
        edges=(proven_edge,),
    )
    conditional_path = EscalationPath(
        source_id=ALICE,
        target_id=ADMIN,
        kind=EscalationKind.REACH_ADMIN,
        edges=(conditional_edge,),
    )
    assert confidence_for(proven_path) == 1.0
    assert confidence_for(conditional_path) < 1.0


def test_weights_are_normalized() -> None:
    weights = RiskWeights()
    assert abs(weights.total() - 1.0) < 1e-9
