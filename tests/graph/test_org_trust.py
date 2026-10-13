"""Cross-account trust gated by aws:PrincipalOrgID resolves against org context.

A role that trusts another account's root but only within the same AWS
Organization should produce a proven assume edge for an in-org principal, a
conditional edge when the org is unknown, and no edge for an out-of-org
principal.
"""

from __future__ import annotations

from trustmesh.graph.builder import build_graph
from trustmesh.ingest.aws import parse_trust_statements
from trustmesh.ir.edges import EdgeConfidence, EdgeVerb
from trustmesh.ir.models import (
    Account,
    Environment,
    Identity,
    IdentityType,
)

ACCOUNT_A = "111111111111"
ACCOUNT_B = "222222222222"
ROLE = f"arn:aws:iam::{ACCOUNT_A}:role/shared"
USER = f"arn:aws:iam::{ACCOUNT_B}:user/partner"


def _env(a_org: str | None, b_org: str | None) -> Environment:
    trust = parse_trust_statements(
        {
            "Statement": [
                {
                    "Sid": "SameOrgOnly",
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_B}:root"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-main"}},
                }
            ]
        },
        role_id=ROLE,
    )
    return Environment(
        environment_id="org-trust",
        accounts=[
            Account(account_id=ACCOUNT_A, org_id=a_org),
            Account(account_id=ACCOUNT_B, org_id=b_org),
        ],
        identities=[
            Identity(
                identity_id=ROLE,
                name="shared",
                type=IdentityType.ROLE,
                account=ACCOUNT_A,
                trust_policy=trust,
            ),
            Identity(
                identity_id=USER,
                name="partner",
                type=IdentityType.USER,
                account=ACCOUNT_B,
            ),
        ],
    )


def _assume_edge(env: Environment):
    graph = build_graph(env)
    return next(
        (
            e
            for e in graph.out_edges(USER)
            if e.dst == ROLE and e.verb is EdgeVerb.CAN_ASSUME
        ),
        None,
    )


def test_in_org_principal_gets_a_proven_edge() -> None:
    edge = _assume_edge(_env("o-main", "o-main"))
    assert edge is not None
    assert edge.confidence is EdgeConfidence.PROVEN


def test_out_of_org_principal_is_blocked() -> None:
    assert _assume_edge(_env("o-main", "o-other")) is None


def test_unknown_org_is_conditional() -> None:
    edge = _assume_edge(_env("o-main", None))
    assert edge is not None
    assert edge.confidence is EdgeConfidence.CONDITIONAL
