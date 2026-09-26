"""Tests for the escalation technique library."""

from __future__ import annotations

from trustmesh.ir.edges import EdgeVerb, PermissionEdge
from trustmesh.reach.techniques import TECHNIQUES, match_edge, technique_by_id


def _edge(verb: EdgeVerb, action: str) -> PermissionEdge:
    return PermissionEdge(src="a", dst="b", verb=verb, action=action)


def test_technique_ids_are_unique() -> None:
    ids = [t.technique_id for t in TECHNIQUES]
    assert len(ids) == len(set(ids))


def test_attach_user_policy_matches() -> None:
    technique = match_edge(_edge(EdgeVerb.CAN_ATTACH_POLICY_TO, "iam:AttachUserPolicy"))
    assert technique is not None
    assert technique.technique_id == "iam-attach-user-policy"


def test_passrole_lambda_matches_compound_action() -> None:
    technique = match_edge(
        _edge(EdgeVerb.CAN_RUN_AS, "iam:PassRole+lambda:CreateFunction")
    )
    assert technique is not None
    assert technique.technique_id == "passrole-lambda"


def test_assume_role_matches() -> None:
    technique = match_edge(_edge(EdgeVerb.CAN_ASSUME, "sts:AssumeRole"))
    assert technique is not None
    assert technique.technique_id == "sts-assume-role"


def test_unknown_edge_has_no_technique() -> None:
    assert match_edge(_edge(EdgeVerb.MEMBER_OF, "iam:group-membership")) is None


def test_technique_lookup_by_id() -> None:
    assert technique_by_id("passrole-ec2") is not None
    assert technique_by_id("does-not-exist") is None
