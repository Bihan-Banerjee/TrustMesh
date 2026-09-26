"""Tests for the reachability engine on the starter-org scenario."""

from __future__ import annotations

import pytest

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.reach import analyze
from trustmesh.reach.model import AnalysisResult, EscalationKind

ALICE = "arn:aws:iam::111122223333:user/alice"
CI = "arn:aws:iam::111122223333:role/ci-deployer"
ADMIN = "arn:aws:iam::111122223333:role/admin"
PARTNER = "arn:aws:iam::111122223333:role/partner-access"
DATA_LAKE = "arn:aws:s3:::acme-data-lake"


@pytest.fixture(scope="module")
def result() -> AnalysisResult:
    return analyze(build_starter_org())


def test_admin_and_partner_are_not_reported_as_sources(result: AnalysisResult) -> None:
    # Both already hold AdministratorAccess, so they are not escalation sources.
    assert not result.paths_from(ADMIN)
    assert not result.paths_from(PARTNER)


def test_alice_has_self_escalation(result: AnalysisResult) -> None:
    self_paths = [
        p for p in result.paths_from(ALICE) if p.kind is EscalationKind.SELF_ESCALATION
    ]
    assert len(self_paths) == 1
    path = self_paths[0]
    assert path.target_id == ALICE
    assert path.technique_ids == ("iam-attach-user-policy",)
    assert path.edges[0].granted_by[0].sid == "SelfAttach"


def test_alice_reaches_admin_via_assume_chain(result: AnalysisResult) -> None:
    reach = [p for p in result.paths_from(ALICE) if p.kind is EscalationKind.REACH_ADMIN]
    assert reach
    # There is a two-hop chain (assume ci-deployer, then reach admin).
    assert any(p.length == 2 and p.edges[0].dst == CI for p in reach)
    # And a path that uses the PassRole+Lambda run-as technique.
    assert any("passrole-lambda" in p.technique_ids for p in reach)


def test_ci_deployer_reaches_admin(result: AnalysisResult) -> None:
    ci_paths = result.paths_from(CI)
    assert ci_paths
    assert all(p.target_id == ADMIN for p in ci_paths)
    techniques = {t for p in ci_paths for t in p.technique_ids}
    assert {"sts-assume-role", "passrole-lambda"} <= techniques


def test_sensitive_access_includes_overbroad_bucket_directly(
    result: AnalysisResult,
) -> None:
    alice_pii = [
        a
        for a in result.sensitive_access
        if a.source_id == ALICE and a.resource_arn == DATA_LAKE
    ]
    assert len(alice_pii) == 1
    # The over-broad resource policy grants access directly, with no hops.
    assert alice_pii[0].via == ()
    assert alice_pii[0].sensitivity == "pii"


def test_no_duplicate_sensitive_findings(result: AnalysisResult) -> None:
    keys = [(a.source_id, a.resource_arn) for a in result.sensitive_access]
    assert len(keys) == len(set(keys))
