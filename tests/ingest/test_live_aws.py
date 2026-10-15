"""Live AWS ingestion, exercised against moto (an in-memory AWS mock).

No real AWS account is touched: moto intercepts every boto3 call, so these tests
run the exact read-only ingestion code paths the live path uses.
"""

from __future__ import annotations

import json

import pytest

boto3 = pytest.importorskip("boto3")
mock_aws = pytest.importorskip("moto").mock_aws

from typer.testing import CliRunner  # noqa: E402

from trustmesh.cli.main import app  # noqa: E402
from trustmesh.ingest.live_aws import ingest_live_aws  # noqa: E402
from trustmesh.risk import score_environment  # noqa: E402

ACCOUNT = "123456789012"
ADMIN_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}


def _build_account(iam: object) -> None:
    admin_arn = iam.create_policy(  # type: ignore[attr-defined]
        PolicyName="AdminAll", PolicyDocument=json.dumps(ADMIN_DOC)
    )["Policy"]["Arn"]

    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:user/alice"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    iam.create_role(RoleName="admin", AssumeRolePolicyDocument=json.dumps(trust))  # type: ignore[attr-defined]
    iam.attach_role_policy(RoleName="admin", PolicyArn=admin_arn)  # type: ignore[attr-defined]

    iam.create_user(UserName="alice")  # type: ignore[attr-defined]
    iam.put_user_policy(  # type: ignore[attr-defined]
        UserName="alice",
        PolicyName="self-attach",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "SelfAttach",
                        "Effect": "Allow",
                        "Action": "iam:AttachUserPolicy",
                        "Resource": f"arn:aws:iam::{ACCOUNT}:user/alice",
                    }
                ],
            }
        ),
    )

    # A role trusting an external account should be flagged externally assumable.
    ext_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    iam.create_role(RoleName="partner", AssumeRolePolicyDocument=json.dumps(ext_trust))  # type: ignore[attr-defined]
    iam.attach_role_policy(RoleName="partner", PolicyArn=admin_arn)  # type: ignore[attr-defined]


@mock_aws
def test_live_aws_ingest_builds_environment() -> None:
    session = boto3.Session(region_name="us-east-1")
    _build_account(session.client("iam"))

    env = ingest_live_aws(session=session)

    assert env.environment_id == f"aws-{ACCOUNT}"
    alice = env.identity_by_id(f"arn:aws:iam::{ACCOUNT}:user/alice")
    assert alice is not None
    assert alice.inline_policies and alice.inline_policies[0].name == "self-attach"

    admin = env.identity_by_id(f"arn:aws:iam::{ACCOUNT}:role/admin")
    assert admin is not None and admin.trust_policy
    assert admin.attached_policy_ids  # the AdminAll managed policy is attached

    partner = env.identity_by_id(f"arn:aws:iam::{ACCOUNT}:role/partner")
    assert partner is not None and partner.externally_assumable

    # The ingested account analyzes like any other environment.
    _, scored = score_environment(env)
    assert any("alice" in s.path.source_id for s in scored)


@mock_aws
def test_live_aws_includes_resources() -> None:
    session = boto3.Session(region_name="us-east-1")
    _build_account(session.client("iam"))

    s3 = session.client("s3")
    s3.create_bucket(Bucket="acme-pii-data")
    s3.put_bucket_policy(
        Bucket="acme-pii-data",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "Public",
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::acme-pii-data/*",
                    }
                ],
            }
        ),
    )

    env = ingest_live_aws(session=session, include_resources=True)
    bucket = env.resource_by_arn("arn:aws:s3:::acme-pii-data")
    assert bucket is not None
    assert bucket.resource_policy_id is not None
    # The name hint marks it sensitive.
    assert bucket.sensitivity.value == "pii"


@mock_aws
def test_cli_ingest_aws(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    _build_account(boto3.Session(region_name="us-east-1").client("iam"))
    out = tmp_path / "live-env.json"
    result = CliRunner().invoke(app, ["ingest", "aws", "--analyze", "--out", str(out)])
    assert result.exit_code == 0, result.stdout
    assert "Ingested" in result.stdout
    assert out.exists()
