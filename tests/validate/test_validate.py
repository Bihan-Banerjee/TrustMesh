"""Access Analyzer reconciliation and last-accessed unused-permission detection."""

from __future__ import annotations

from datetime import UTC, datetime

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.validate import reconcile_external_access, unused_permissions

PARTNER_ACCESS = "arn:aws:iam::111122223333:role/partner-access"
CI = "arn:aws:iam::111122223333:role/ci-deployer"


def test_reconcile_agrees_on_the_externally_assumable_role() -> None:
    env = build_starter_org()
    export = {
        "findings": [
            {
                "resource": PARTNER_ACCESS,
                "status": "ACTIVE",
                "resourceType": "AWS::IAM::Role",
            },
            {"resource": "arn:aws:s3:::leaky-bucket", "status": "ACTIVE"},
        ]
    }
    rec = reconcile_external_access(env, export)
    assert PARTNER_ACCESS in rec.agreed
    # Access Analyzer flags a bucket TrustMesh's env does not know about.
    assert "arn:aws:s3:::leaky-bucket" in rec.analyzer_only
    assert 0.0 <= rec.agreement_rate <= 1.0


def test_reconcile_ignores_resolved_findings() -> None:
    env = build_starter_org()
    export = {"findings": [{"resource": PARTNER_ACCESS, "status": "RESOLVED"}]}
    rec = reconcile_external_access(env, export)
    assert PARTNER_ACCESS not in rec.agreed
    # TrustMesh still considers it exposed, so it lands in trustmesh_only.
    assert PARTNER_ACCESS in rec.trustmesh_only


def test_unused_permissions_flags_stale_services() -> None:
    export = {
        "principals": [
            {
                "id": CI,
                "services": [
                    {"service": "lambda", "last_authenticated": "2026-09-15T00:00:00Z"},
                    {"service": "iam", "last_authenticated": None},
                    {"service": "ec2", "last_authenticated": "2024-01-01T00:00:00Z"},
                ],
            }
        ]
    }
    reference = datetime(2026, 10, 1, tzinfo=UTC)
    rows = unused_permissions(export, window_days=90, reference=reference)
    assert len(rows) == 1
    row = rows[0]
    assert row.used == ["lambda"]
    assert row.unused == ["ec2", "iam"]
    assert 0.0 < row.unused_fraction < 1.0


def test_unused_permissions_filters_by_environment() -> None:
    env = build_starter_org()
    export = {
        "principals": [
            {"id": "arn:aws:iam::111122223333:role/ghost", "services": []},
            {"id": CI, "services": [{"service": "iam", "last_authenticated": None}]},
        ]
    }
    rows = unused_permissions(export, env=env, window_days=90)
    # The unknown principal is dropped; only the in-env one remains.
    assert [r.principal_id for r in rows] == [CI]
