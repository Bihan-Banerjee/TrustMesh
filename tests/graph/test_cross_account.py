"""External principals and cross-account edges from trust and resource policies."""

from __future__ import annotations

from trustmesh.graph import build_graph, to_graphology
from trustmesh.ingest.aws import parse_policy_document
from trustmesh.ingest.scenarios import PARTNER_ACCOUNT, build_starter_org
from trustmesh.ir.edges import EdgeVerb
from trustmesh.ir.models import (
    Account,
    Environment,
    Policy,
    PolicyKind,
    Resource,
    Sensitivity,
)

PARTNER_ROOT = f"arn:aws:iam::{PARTNER_ACCOUNT}:root"
PARTNER_ACCESS = "arn:aws:iam::111122223333:role/partner-access"


def test_external_account_becomes_a_node_and_assume_edge() -> None:
    graph = build_graph(build_starter_org())
    assert PARTNER_ROOT in graph.nodes
    node = graph.nodes[PARTNER_ROOT]
    assert node.attrs.get("external") == "true"
    assert any(
        e.dst == PARTNER_ACCESS and e.verb is EdgeVerb.CAN_ASSUME
        for e in graph.out_edges(PARTNER_ROOT)
    )


def test_cross_account_flag_in_graphology() -> None:
    payload = to_graphology(build_graph(build_starter_org()))
    edge = next(
        e
        for e in payload["edges"]
        if e["source"] == PARTNER_ROOT and e["target"] == PARTNER_ACCESS
    )
    assert edge["attributes"]["cross_account"] is True


def test_public_resource_policy_creates_a_public_node() -> None:
    bucket = "arn:aws:s3:::public-exfil"
    policy: Policy = parse_policy_document(
        {
            "Statement": [
                {
                    "Sid": "PublicRead",
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": [bucket, f"{bucket}/*"],
                }
            ]
        },
        policy_id=f"{bucket}::resource-policy",
        name="public",
        kind=PolicyKind.RESOURCE,
        attached_to=bucket,
    )
    env = Environment(
        environment_id="public-bucket",
        accounts=[Account(account_id="111122223333")],
        resources=[
            Resource(
                arn=bucket,
                name="public-exfil",
                service="s3",
                resource_type="bucket",
                account="111122223333",
                sensitivity=Sensitivity.PII,
                resource_policy_id=f"{bucket}::resource-policy",
            )
        ],
        policies={policy.policy_id: policy},
    )
    graph = build_graph(env)
    assert "external:public" in graph.nodes
    assert any(
        e.dst == bucket and e.verb is EdgeVerb.CAN_ACCESS
        for e in graph.out_edges("external:public")
    )
