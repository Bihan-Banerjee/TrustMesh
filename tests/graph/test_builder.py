"""The graph builder must recover the seeded escalation edges of starter-org."""

from __future__ import annotations

import pytest

from trustmesh.graph import build_graph, to_graphology
from trustmesh.graph.model import IdentityGraph
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.ir.edges import EdgeVerb

ALICE = "arn:aws:iam::111122223333:user/alice"
CI = "arn:aws:iam::111122223333:role/ci-deployer"
ADMIN = "arn:aws:iam::111122223333:role/admin"
DATA_LAKE = "arn:aws:s3:::acme-data-lake"


@pytest.fixture(scope="module")
def graph() -> IdentityGraph:
    return build_graph(build_starter_org())


def _has_edge(graph: IdentityGraph, src: str, dst: str, verb: EdgeVerb) -> bool:
    return any(e.dst == dst and e.verb is verb for e in graph.out_edges(src))


def test_all_nodes_present(graph: IdentityGraph) -> None:
    assert ALICE in graph.nodes
    assert ADMIN in graph.nodes
    assert DATA_LAKE in graph.nodes


def test_alice_can_self_attach_policy(graph: IdentityGraph) -> None:
    # The classic self-escalation: alice can attach a managed policy to herself.
    assert _has_edge(graph, ALICE, ALICE, EdgeVerb.CAN_ATTACH_POLICY_TO)


def test_alice_can_assume_ci_deployer(graph: IdentityGraph) -> None:
    assert _has_edge(graph, ALICE, CI, EdgeVerb.CAN_ASSUME)


def test_ci_can_pass_and_run_as_admin(graph: IdentityGraph) -> None:
    # ci-deployer has iam:PassRole on admin plus lambda:CreateFunction, and the
    # admin role trusts lambda.amazonaws.com, so the run-as holds.
    assert _has_edge(graph, CI, ADMIN, EdgeVerb.CAN_PASS_ROLE)
    assert _has_edge(graph, CI, ADMIN, EdgeVerb.CAN_RUN_AS)


def test_run_as_edge_cites_the_service_trust(graph: IdentityGraph) -> None:
    runas = [
        e for e in graph.out_edges(CI) if e.dst == ADMIN and e.verb is EdgeVerb.CAN_RUN_AS
    ]
    assert runas
    sids = {ref.sid for ref in runas[0].granted_by}
    # Provenance spans the PassRole grant, the compute grant, and the trust that
    # lets the Lambda service assume the role.
    assert {"PassAdminRole", "CreateLambda", "AllowLambdaService"} <= sids


def test_run_as_requires_service_trust() -> None:
    # A role that is passable and whose principal can create compute, but which
    # does NOT trust the compute service, must not get a run-as edge (the earlier
    # builder produced this false positive).
    from trustmesh.ingest.aws import parse_trust_statements
    from trustmesh.ingest.scenarios import ACCOUNT, _iam_arn, build_starter_org
    from trustmesh.ir.models import Statement

    env = build_starter_org()
    admin = env.identity_by_id(_iam_arn(ACCOUNT, "role/admin"))
    assert admin is not None
    # Replace the admin trust so it only trusts ci-deployer (no Lambda service).
    ci_only = parse_trust_statements(
        {
            "Statement": [
                {
                    "Sid": "AllowCiAssume",
                    "Effect": "Allow",
                    "Principal": {"AWS": _iam_arn(ACCOUNT, "role/ci-deployer")},
                    "Action": "sts:AssumeRole",
                }
            ]
        },
        role_id=admin.identity_id,
    )
    stripped: list[Statement] = ci_only
    admin_no_service = admin.model_copy(update={"trust_policy": stripped})
    env.identities = [
        admin_no_service if i.identity_id == admin.identity_id else i
        for i in env.identities
    ]

    graph = build_graph(env)
    ci = _iam_arn(ACCOUNT, "role/ci-deployer")
    assert _has_edge(graph, ci, admin.identity_id, EdgeVerb.CAN_PASS_ROLE)
    assert not _has_edge(graph, ci, admin.identity_id, EdgeVerb.CAN_RUN_AS)


def test_ci_can_assume_admin(graph: IdentityGraph) -> None:
    assert _has_edge(graph, CI, ADMIN, EdgeVerb.CAN_ASSUME)


def test_edges_carry_provenance(graph: IdentityGraph) -> None:
    attach_edges = [
        e
        for e in graph.out_edges(ALICE)
        if e.verb is EdgeVerb.CAN_ATTACH_POLICY_TO and e.dst == ALICE
    ]
    assert attach_edges
    assert attach_edges[0].granted_by
    assert attach_edges[0].granted_by[0].sid == "SelfAttach"


def test_graphology_export_shape(graph: IdentityGraph) -> None:
    payload = to_graphology(graph)
    assert set(payload) == {"nodes", "edges"}
    assert all("key" in n and "attributes" in n for n in payload["nodes"])
    assert all({"source", "target", "attributes"} <= set(e) for e in payload["edges"])
