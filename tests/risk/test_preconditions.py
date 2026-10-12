"""Precondition classification and its effect on confidence."""

from __future__ import annotations

from trustmesh.ir.edges import EdgeConfidence, EdgeVerb, PermissionEdge
from trustmesh.reach.model import EscalationKind, EscalationPath
from trustmesh.risk.confidence import confidence_for
from trustmesh.risk.preconditions import classify_key, preconditions_for


def _path(*gating: str) -> EscalationPath:
    edge = PermissionEdge(
        src="a",
        dst="b",
        verb=EdgeVerb.CAN_ASSUME,
        action="sts:AssumeRole",
        confidence=EdgeConfidence.CONDITIONAL,
        gating_conditions=list(gating),
    )
    return EscalationPath(
        source_id="a",
        target_id="b",
        kind=EscalationKind.REACH_ADMIN,
        edges=(edge,),
        conditional=True,
    )


def test_classify_controllable_vs_barrier() -> None:
    assert classify_key("aws:SecureTransport") == ("transport", True)
    assert classify_key("aws:RequestTag/team") == ("request-tag", True)
    assert classify_key("aws:SourceIp")[1] is False
    assert classify_key("aws:MultiFactorAuthPresent")[1] is False
    assert classify_key("sts:ExternalId")[1] is False
    assert classify_key("aws:PrincipalOrgID") == ("org-boundary", False)


def test_preconditions_parse_gating_strings() -> None:
    path = _path("StringEquals aws:PrincipalOrgID in [o-main] (unproven)")
    pcs = preconditions_for(path)
    assert len(pcs) == 1
    assert pcs[0].key == "aws:PrincipalOrgID"
    assert pcs[0].operator == "StringEquals"
    assert pcs[0].attacker_controllable is False


def test_controllable_condition_barely_dents_confidence() -> None:
    controllable = confidence_for(_path("Bool aws:SecureTransport in [true] (unproven)"))
    barrier = confidence_for(
        _path("Bool aws:MultiFactorAuthPresent in [true] (unproven)")
    )
    assert controllable > barrier
    assert controllable > 0.9


def test_unsupported_operator_discounts_further() -> None:
    supported = confidence_for(
        _path("Bool aws:MultiFactorAuthPresent in [true] (unproven)")
    )
    unsupported = confidence_for(
        _path("WeirdOp aws:MultiFactorAuthPresent in [x] (unsupported)")
    )
    assert unsupported < supported
