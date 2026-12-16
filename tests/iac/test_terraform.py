"""Terraform plan scanning."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from trustmesh.iac import IacError, read_terraform_plan
from trustmesh.ir.models import Account, Environment, Identity, IdentityType, Sensitivity
from trustmesh.risk import score_environment

FIXTURE = Path(__file__).parent / "fixtures" / "terraform"
ACCT = "111122223333"
ADMIN_DOC = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
)


def _res(address: str, values: dict[str, Any], mode: str = "managed") -> dict[str, Any]:
    parts = address.split(".")
    own = parts[-3:] if mode == "data" else parts[-2:]
    return {
        "address": address,
        "mode": mode,
        "type": own[-2],
        "name": own[-1],
        "values": values,
    }


def _plan(
    resources: list[dict[str, Any]],
    config: list[dict[str, Any]] | None = None,
    unknown: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "format_version": "1.2",
        "planned_values": {"root_module": {"resources": resources}},
        "resource_changes": [
            {
                "address": r["address"],
                "change": {"after_unknown": (unknown or {}).get(r["address"], {})},
            }
            for r in resources
        ],
        "configuration": {"root_module": {"resources": config or []}},
    }


def test_fixture_plan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(FIXTURE)
    model = read_terraform_plan(Path("plan.json"))
    assert model.account == ACCT  # from data.aws_caller_identity
    env = model.environment("iac")
    by_name = {i.name: i for i in env.identities}
    assert set(by_name) == {"dev", "ci", "deployer"}
    # Resolved through references: an ARN Terraform only knows after apply.
    assert by_name["ci"].attached_policy_ids == [
        f"arn:aws:iam::{ACCT}:policy/ci-passrole",
        "arn:aws:iam::aws:policy/ReadOnlyAccess",
    ]
    # The data source JSON was unknown; it was rebuilt from its blocks, and its
    # resource came through the module output.
    inline = by_name["dev"].inline_policies[0]
    assert inline.name == "assume-deployer"
    assert inline.statements[0].resources == [f"arn:aws:iam::{ACCT}:role/deployer"]
    assert env.resources[0].sensitivity is Sensitivity.PII
    assert model.unknowns == [
        "AWS managed policy ReadOnlyAccess is attached but not modeled; its grants are not analyzed",
        "aws_iam_role_policy.ci_bucket.policy: policy document is not known at plan time; its grants are not analyzed",
    ]
    _, scored = score_environment(env)
    assert [(s.path.source_id, s.path.target_id) for s in scored] == [
        (f"arn:aws:iam::{ACCT}:user/dev", f"arn:aws:iam::{ACCT}:role/deployer")
    ]
    assert model.location_of(scored[0].path, env) == ("main.tf", 15)
    assert model.locations[f"arn:aws:iam::{ACCT}:role/deployer"] == (
        "modules/iam/main.tf",
        1,
    )


def test_account_option_and_placeholders() -> None:
    plan = _plan(
        [
            _res(
                "aws_iam_role.r",
                {"name_prefix": "app-", "assume_role_policy": "not json"},
            ),
            _res("aws_s3_bucket.b", {"bucket_prefix": "logs-"}),
            _res("aws_iam_user_policy_attachment.a", {}),
        ]
    )
    model = read_terraform_plan(plan, account="999999999999")
    env = model.environment("x")
    assert (
        env.identities[0].identity_id == "arn:aws:iam::999999999999:role/app--generated"
    )
    assert env.resources[0].arn == "arn:aws:s3:::logs--generated"
    assert any("name is generated at apply time" in n for n in model.unknowns)
    assert any("not valid JSON" in n for n in model.unknowns)
    assert any("not known at plan time" in n for n in model.unknowns)
    assert read_terraform_plan(_plan([])).account == "000000000000"


def test_links_groups_and_resources() -> None:
    plan = _plan(
        [
            _res("aws_iam_user.u", {"name": "u"}),
            _res("aws_iam_group.g", {"name": "g"}),
            _res(
                "aws_iam_role.r",
                {
                    "name": "r",
                    "assume_role_policy": None,
                    "inline_policy": [{"name": "inl", "policy": ADMIN_DOC}],
                    "managed_policy_arns": ["arn:aws:iam::aws:policy/IAMFullAccess"],
                },
            ),
            _res("aws_iam_policy.p", {"name": "p", "policy": ADMIN_DOC}),
            _res(
                "aws_iam_group_policy.gp",
                {"name": "gp", "group": "g", "policy": ADMIN_DOC},
            ),
            _res("aws_iam_user_group_membership.m", {"user": "u", "groups": ["g"]}),
            _res("aws_iam_group_membership.m2", {"group": "g", "users": ["u"]}),
            _res(
                "aws_iam_policy_attachment.pa",
                {
                    "policy_arn": f"arn:aws:iam::{ACCT}:policy/p",
                    "users": ["u"],
                    "roles": [],
                    "groups": [],
                },
            ),
            _res(
                "aws_s3_bucket_policy.bp",
                {"bucket": "arn:aws:s3:::shared", "policy": ADMIN_DOC},
            ),
            _res("aws_kms_key.k", {"policy": ADMIN_DOC, "tags": {}}),
        ]
    )
    model = read_terraform_plan(plan, account=ACCT)
    env = model.environment("x")
    user = env.identity_by_id(f"arn:aws:iam::{ACCT}:user/u")
    assert user is not None and user.group_ids == [f"arn:aws:iam::{ACCT}:group/g"]
    assert user.attached_policy_ids == [f"arn:aws:iam::{ACCT}:policy/p"]
    role = env.identity_by_id(f"arn:aws:iam::{ACCT}:role/r")
    assert role is not None and role.inline_policies[0].name == "inl"
    assert "arn:aws:iam::aws:policy/IAMFullAccess" in env.policies
    resources = {r.arn: r for r in env.resources}
    assert (
        resources["arn:aws:s3:::shared"].resource_policy_id
        == "arn:aws:s3:::shared#policy"
    )
    key = resources["arn:aws:kms:us-east-1:111122223333:key/aws_kms_key.k"]
    assert key.sensitivity is Sensitivity.SECRETS and key.resource_policy_id


def test_baseline_merge_and_scps() -> None:
    base = Environment(
        environment_id="live",
        accounts=[
            Account(
                account_id=ACCT,
                ou_path=["r-root", "ou-prod"],
                scp_levels=[["full"], ["full"], ["full"]],
            )
        ],
        identities=[
            Identity(
                identity_id=f"arn:aws:iam::{ACCT}:role/existing",
                name="existing",
                type=IdentityType.ROLE,
                account=ACCT,
            )
        ],
    )
    scp = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": "iam:*", "Resource": "*"}],
        }
    )
    plan = _plan(
        [
            _res(
                "aws_iam_role_policy_attachment.a",
                {
                    "role": "existing",
                    "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                },
            ),
            _res(
                "aws_iam_role_policy.b",
                {"role": "ghost", "name": "x", "policy": ADMIN_DOC},
            ),
            _res(
                "aws_organizations_policy.deny",
                {"name": "deny-iam", "type": "SERVICE_CONTROL_POLICY", "content": scp},
            ),
            _res(
                "aws_organizations_policy.tag",
                {"name": "tags", "type": "TAG_POLICY", "content": "{}"},
            ),
            _res("aws_organizations_policy_attachment.ou", {"target_id": "ou-prod"}),
            _res("aws_organizations_policy_attachment.acct", {"target_id": ACCT}),
            _res(
                "aws_organizations_policy_attachment.lost", {"target_id": "ou-elsewhere"}
            ),
        ],
        config=[
            {
                "address": f"aws_organizations_policy_attachment.{n}",
                "expressions": {
                    "policy_id": {
                        "references": [
                            "aws_organizations_policy.deny.id",
                            "aws_organizations_policy.deny",
                        ]
                    }
                },
            }
            for n in ("ou", "acct", "lost")
        ],
    )
    model = read_terraform_plan(plan, account=ACCT)
    env = model.environment("live", base)
    existing = env.identity_by_id(f"arn:aws:iam::{ACCT}:role/existing")
    assert existing is not None and existing.attached_policy_ids == [
        "arn:aws:iam::aws:policy/AdministratorAccess"
    ]
    scp_id = f"arn:aws:organizations::{ACCT}:policy/deny-iam"
    levels = env.accounts[0].scp_levels
    assert scp_id in levels[1] and scp_id in levels[2] and scp_id not in levels[0]
    assert any("ghost" in n and "--baseline" in n for n in model.unknowns)
    assert any("ou-elsewhere" in n for n in model.unknowns)
    assert "tags" not in {p.name for p in env.policies.values()}
    # Without the baseline the attachment has nowhere to go.
    alone = read_terraform_plan(plan, account=ACCT)
    alone.environment("x")
    assert any("existing" in n for n in alone.unknowns)


def test_errors(tmp_path: Path) -> None:
    with pytest.raises(IacError, match="not a Terraform plan"):
        read_terraform_plan({"resources": []})
    bad = tmp_path / "plan.json"
    bad.write_text("{nope", "utf-8")
    with pytest.raises(IacError, match="could not read"):
        read_terraform_plan(bad)
