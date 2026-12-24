"""Organization-wide AWS ingestion, against a moto organization.

The organization:

    root  (RCP: no s3:PutObject)
      prod     (SCP: deny iam:*)   -> account "prod-app"
      sandbox                      -> account "sandbox-dev"
    plus the management account

Both member accounts have the same self-escalating user, so the SCP on prod is
what separates them.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

boto3 = pytest.importorskip("boto3")
mock_aws = pytest.importorskip("moto").mock_aws

from typer.testing import CliRunner  # noqa: E402

from trustmesh.cli.main import app  # noqa: E402
from trustmesh.ingest import live_aws_org  # noqa: E402
from trustmesh.ingest.live_aws_org import ingest_aws_org  # noqa: E402
from trustmesh.ir.models import Environment, PolicyKind  # noqa: E402
from trustmesh.policy.evaluator import DecisionEffect, evaluate  # noqa: E402
from trustmesh.risk import score_environment  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def _doc(effect: str, action: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": effect, "Action": action, "Resource": "*"}],
        }
    )


def _member_iam(session: Any, account_id: str, partner: str | None = None) -> None:
    creds = session.client("sts").assume_role(
        RoleArn=f"arn:aws:iam::{account_id}:role/setup", RoleSessionName="setup"
    )["Credentials"]
    iam = boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name="us-east-1",
    ).client("iam")
    iam.create_user(UserName="dev")
    # A managed policy, so the merged environment carries each account's policies.
    reader = iam.create_policy(
        PolicyName="reader", PolicyDocument=_doc("Allow", "s3:Get*")
    )
    iam.attach_user_policy(UserName="dev", PolicyArn=reader["Policy"]["Arn"])
    iam.put_user_policy(
        UserName="dev",
        PolicyName="self-attach",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "iam:AttachUserPolicy",
                        "Resource": f"arn:aws:iam::{account_id}:user/dev",
                    }
                ],
            }
        ),
    )
    if partner:
        trust = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{partner}:root"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
        iam.create_role(
            RoleName="from-sandbox", AssumeRolePolicyDocument=json.dumps(trust)
        )


@pytest.fixture()
def org(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        client = session.client("organizations")
        client.create_organization(FeatureSet="ALL")
        root = client.list_roots()["Roots"][0]["Id"]
        ids: dict[str, str] = {"root": root}
        for name in ("prod", "sandbox"):
            ids[name] = client.create_organizational_unit(ParentId=root, Name=name)[
                "OrganizationalUnit"
            ]["Id"]
        for name, ou in (("prod-app", "prod"), ("sandbox-dev", "sandbox")):
            account = client.create_account(AccountName=name, Email=f"{name}@example.com")
            ids[name] = account["CreateAccountStatus"]["AccountId"]
            client.move_account(
                AccountId=ids[name], SourceParentId=root, DestinationParentId=ids[ou]
            )
        scp = client.create_policy(
            Content=_doc("Deny", "iam:*"),
            Description="",
            Name="no-iam",
            Type="SERVICE_CONTROL_POLICY",
        )["Policy"]["PolicySummary"]
        client.attach_policy(PolicyId=scp["Id"], TargetId=ids["prod"])
        rcp = client.create_policy(
            Content=_doc("Deny", "s3:PutObject"),
            Description="",
            Name="no-put",
            Type="RESOURCE_CONTROL_POLICY",
        )["Policy"]["PolicySummary"]
        client.attach_policy(PolicyId=rcp["Id"], TargetId=root)
        ids["scp"], ids["rcp"] = scp["Arn"], rcp["Arn"]
        ids["mgmt"] = client.describe_organization()["Organization"]["MasterAccountId"]
        _member_iam(session, ids["prod-app"], partner=ids["sandbox-dev"])
        _member_iam(session, ids["sandbox-dev"])
        yield session, ids


def test_reads_the_tree_policies_and_every_account(org: Any) -> None:
    session, ids = org
    seen: list[tuple[str, str | None]] = []
    result = ingest_aws_org(session=session, on_account=lambda a, e: seen.append((a, e)))
    env = result.environment
    assert not result.partial and result.filtered == []
    assert set(result.scanned) == {ids["prod-app"], ids["sandbox-dev"], ids["mgmt"]}
    assert len(seen) == 3 and all(e is None for _, e in seen)

    accounts = {a.account_id: a for a in env.accounts}
    prod = accounts[ids["prod-app"]]
    assert prod.ou_path == [ids["root"], ids["prod"]]
    assert prod.org_id and prod.org_id == env.environment_id.removeprefix("aws-org-")
    assert ids["scp"] in prod.scp_levels[1] and len(prod.scp_levels) == 3
    assert ids["rcp"] in prod.rcp_levels[0]  # beside the default RCPFullAWSAccess
    assert accounts[ids["mgmt"]].is_management and not prod.is_management
    assert env.policies[ids["rcp"]].kind is PolicyKind.RCP

    units = {u.ou_id: u for u in env.organizational_units}
    assert (
        units[ids["root"]].parent_id is None
        and units[ids["prod"]].parent_id == ids["root"]
    )
    assert ids["scp"] in units[ids["prod"]].scp_ids

    devs = {i.account for i in env.identities if i.name == "dev"}
    assert devs == {ids["prod-app"], ids["sandbox-dev"]}
    # Survives a JSON round trip unchanged.
    again = Environment.model_validate_json(env.model_dump_json())
    assert again.accounts == env.accounts


def test_scp_on_the_ou_removes_the_prod_escalation(org: Any) -> None:
    session, ids = org
    env = ingest_aws_org(session=session).environment
    _, scored = score_environment(env)
    sources = {s.path.source_id for s in scored}
    assert f"arn:aws:iam::{ids['sandbox-dev']}:user/dev" in sources
    assert f"arn:aws:iam::{ids['prod-app']}:user/dev" not in sources

    dev = env.identity_by_id(f"arn:aws:iam::{ids['prod-app']}:user/dev")
    assert dev is not None
    decision = evaluate(env, dev, "iam:AttachUserPolicy", dev.identity_id)
    assert decision.effect is DecisionEffect.EXPLICIT_DENY


def test_filters(org: Any) -> None:
    session, ids = org
    only = ingest_aws_org(session=session, include=["sandbox"])
    assert only.scanned == [ids["sandbox-dev"]]
    assert set(only.filtered) == {ids["prod-app"], ids["mgmt"]}
    assert [a.account_id for a in only.environment.accounts] == [ids["sandbox-dev"]]
    skip = ingest_aws_org(session=session, exclude=[ids["prod"], "*mgmt*"], include=["*"])
    assert skip.scanned == sorted([ids["sandbox-dev"], ids["mgmt"]])
    by_name = ingest_aws_org(session=session, include=["prod-*"], exclude=["sandbox*"])
    assert by_name.scanned == [ids["prod-app"]]


def test_one_failing_account_does_not_stop_the_rest(
    org: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from botocore.exceptions import ClientError

    session, ids = org
    real = live_aws_org.assume_session
    calls: list[dict[str, Any]] = []

    def assume(*args: Any, **kwargs: Any) -> Any:
        calls.append(kwargs)
        if kwargs["account_id"] == ids["prod-app"]:
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "not authorized"}},
                "AssumeRole",
            )
        return real(*args, **kwargs)

    monkeypatch.setattr(live_aws_org, "assume_session", assume)
    result = ingest_aws_org(
        session=session, role_name="Scanner", external_id="ext-123", max_workers=1
    )
    assert result.partial
    assert result.failures == {ids["prod-app"]: "AccessDenied: not authorized"}
    assert ids["sandbox-dev"] in result.scanned
    assert all(
        c["role_name"] == "Scanner" and c["external_id"] == "ext-123" for c in calls
    )
    # The failed account keeps its org policies.
    prod = next(a for a in result.environment.accounts if a.account_id == ids["prod-app"])
    assert ids["scp"] in prod.scp_levels[1]


def test_assume_session_arguments() -> None:
    recorded: dict[str, Any] = {}

    class Sts:
        def assume_role(self, **kwargs: Any) -> Any:
            recorded.update(kwargs)
            return {
                "Credentials": {
                    "AccessKeyId": "A",
                    "SecretAccessKey": "S",
                    "SessionToken": "T",
                }
            }

    live_aws_org.assume_session(
        boto3,
        Sts(),
        account_id="1",
        role_name="R",
        partition="aws-us-gov",
        external_id=None,
        region=None,
    )
    assert (
        recorded["RoleArn"] == "arn:aws-us-gov:iam::1:role/R"
        and "ExternalId" not in recorded
    )
    assert live_aws_org._partition("arn:aws-cn:sts::1:assumed-role/x/y") == "aws-cn"
    assert live_aws_org._partition("") == "aws"
    assert live_aws_org._describe_error(ValueError("boom")) == "ValueError: boom"


def test_cli(org: Any, tmp_path: Path) -> None:
    _, ids = org
    out = tmp_path / "org.json"
    result = CliRunner().invoke(
        app,
        ["ingest", "aws-org", "--exclude", "prod-app", "--analyze", "--out", str(out)],
        env={"COLUMNS": "200"},
    )
    assert result.exit_code == 0, result.output
    assert (
        "from 2 of 2 account(s)" in result.output
        and "Skipped by filters: 1" in result.output
    )
    assert "escalation findings" in result.output
    env = Environment.model_validate_json(out.read_text("utf-8"))
    assert ids["prod-app"] not in {a.account_id for a in env.accounts}


def test_cli_all_accounts_failing_exits_1(
    org: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    del org  # the moto organization must exist

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("no role")

    monkeypatch.setattr(live_aws_org, "ingest_live_aws", fail)
    result = CliRunner().invoke(app, ["ingest", "aws-org"], env={"COLUMNS": "200"})
    assert result.exit_code == 1
    assert (
        "Partial result: 3 account(s)" in result.output
        and "RuntimeError: no role" in result.output
    )


def test_scanner_policy_and_stackset_agree() -> None:
    yaml = pytest.importorskip("yaml")

    class Loader(yaml.SafeLoader):
        pass

    Loader.add_multi_constructor("!", lambda loader, suffix, node: None)
    permissions = ROOT / "docs" / "permissions"
    policy = json.loads((permissions / "aws-readonly-scanner.json").read_text("utf-8"))
    template = yaml.load(
        (permissions / "aws-org-scanner-stackset.yaml").read_text("utf-8"), Loader=Loader
    )
    inline = template["Resources"]["ScannerRole"]["Properties"]["Policies"][0][
        "PolicyDocument"
    ]
    assert inline["Statement"] == policy["Statement"]
    # Every IAM, S3 and KMS call the ingest makes is in the policy.
    source = (ROOT / "packages/trustmesh/trustmesh/ingest/live_aws.py").read_text("utf-8")
    allowed = {
        a.lower().replace(":", ".") for s in policy["Statement"] for a in s["Action"]
    }
    import re

    for service, call in re.findall(
        r"\b(iam|s3|kms)\.(get_[a-z_]+|list_[a-z_]+)\(", source
    ):
        if call == "get_paginator":
            continue
        name = service + "." + call.replace("_", "")
        assert name in allowed or name == "s3.listbuckets", name
    for client, op in re.findall(r'\b(iam|kms)\.get_paginator\("([a-z_]+)"\)', source):
        assert f"{client}.{op.replace('_', '')}" in allowed, op
    for op in re.findall(r'"(list_[a-z]+_policies|get_[a-z]+_policy)"', source):
        assert "iam." + op.replace("_", "") in allowed, op
    org_policy = json.loads((permissions / "aws-org-reader.json").read_text("utf-8"))
    org_actions = {a.lower() for a in org_policy["Statement"][0]["Action"]}
    org_source = (ROOT / "packages/trustmesh/trustmesh/ingest/live_aws_org.py").read_text(
        "utf-8"
    )
    for op in set(re.findall(r'"((?:list|describe)_[a-z_]+)"', org_source)) | {
        "describe_policy"
    }:
        assert "organizations:" + op.replace("_", "") in org_actions, op
