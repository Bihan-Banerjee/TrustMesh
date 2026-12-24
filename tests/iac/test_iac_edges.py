"""Edge cases of the Terraform and CloudFormation readers and the IaC model."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tests.iac.test_terraform import ACCT, ADMIN_DOC, _plan, _res
from trustmesh.iac import IacError, read_cloudformation, read_terraform_plan
from trustmesh.iac.model import IacModel, ScpAttachment, _sensitivity, parse_document
from trustmesh.iac.terraform import TerraformPlan, _display
from trustmesh.ir.models import Account, Environment, Sensitivity


def _tp(
    resources: list[dict[str, Any]],
    config: list[dict[str, Any]] | None = None,
    account: str | None = ACCT,
) -> TerraformPlan:
    return TerraformPlan(_plan(resources, config), source_dir=None, account=account)


def _refs(*refs: str) -> dict[str, Any]:
    return {"references": list(refs)}


# -- Terraform: computed attributes and references --------------------------------


def test_attributes_terraform_only_knows_after_apply() -> None:
    plan = _tp(
        [
            _res("aws_iam_role.named", {"name": "deployer", "arn": "arn:known"}),
            _res("aws_iam_role.generated", {"name_prefix": "svc"}),
            _res("aws_s3_bucket.data", {"bucket": "data-b"}),
            _res("aws_s3_bucket.gen", {"bucket_prefix": "logs"}),
            _res("aws_kms_key.k", {}),
            _res("data.aws_caller_identity.me", {}, mode="data"),
            _res("aws_iam_role_policy.p", {}),
        ],
        config=[{"address": "aws_iam_role_policy.p", "expressions": {"role": _refs()}}],
    )
    res = plan.resources
    assert plan.attr(res["aws_iam_role.named"], "arn") == "arn:known"
    assert plan.attr(res["aws_iam_role.generated"], "id") == "svc-generated"
    assert "aws_iam_role.generated: name is generated" in plan.model.unknowns[0]
    assert plan.attr(res["aws_s3_bucket.data"], "arn") == "arn:aws:s3:::data-b"
    assert plan.attr(res["aws_s3_bucket.data"], "bucket") == "data-b"
    assert plan.attr(res["aws_s3_bucket.gen"], "id") == "logs-generated"
    assert plan.attr(res["aws_kms_key.k"], "key_id").endswith(":key/aws_kms_key.k")
    assert plan.attr(res["data.aws_caller_identity.me"], "account_id") == ACCT
    # A configured attribute with no value and nothing to follow.
    assert plan.attr(res["aws_iam_role_policy.p"], "role") is None
    assert plan.attr(res["aws_iam_role_policy.p"], "unconfigured") is None


def test_the_account_falls_back_when_the_caller_identity_has_none() -> None:
    plan = _tp([_res("data.aws_caller_identity.me", {}, mode="data")], account=None)
    assert plan.model.account == IacModel.account


def test_references_skip_repeats_misses_and_empty_values() -> None:
    plan = _tp(
        [
            _res("aws_iam_role.r", {"name": "target"}),
            _res("aws_iam_role_policy.empty", {}),
            _res("aws_iam_role_policy.p", {}),
        ],
        config=[
            {"address": "aws_iam_role_policy.empty", "expressions": {}},
            {
                "address": "aws_iam_role_policy.p",
                "expressions": {
                    "role": _refs(
                        "aws_iam_role.missing.name",
                        "aws_iam_role.missing.name",
                        "aws_iam_role.r",
                        "aws_iam_role_policy.empty.role",
                        "aws_iam_role.r.name",
                    ),
                    "policy": "scalar",
                },
            },
        ],
    )
    res = plan.resources["aws_iam_role_policy.p"]
    assert plan.resolved(res, "role") == ["target"]
    # A path that runs into a plain value has no references.
    assert plan.resolved(res, "policy", ("deeper",)) == []


def test_policy_documents_rebuilt_from_blocks() -> None:
    plan = _tp(
        [
            _res("aws_iam_role.r", {"name": "app"}),
            _res(
                "data.aws_iam_policy_document.d",
                {
                    "statement": [
                        {
                            "actions": ["sts:AssumeRole"],
                            "principals": [
                                {"type": "Service", "identifiers": ["ec2.amazonaws.com"]},
                                {"identifiers": []},
                            ],
                            "condition": [
                                {
                                    "test": "StringEquals",
                                    "variable": "aws:SourceAccount",
                                    "values": [ACCT],
                                }
                            ],
                        },
                        {"effect": "Deny", "resources": ["*"]},
                    ]
                },
                mode="data",
            ),
            _res("data.aws_iam_policy_document.none", {"statement": []}, mode="data"),
        ],
        config=[
            {
                "address": "data.aws_iam_policy_document.d",
                "expressions": {
                    "statement": [
                        {"principals": [{}, {"identifiers": _refs("aws_iam_role.r.arn")}]}
                    ]
                },
            }
        ],
    )
    document = plan.document_from_blocks(plan.resources["data.aws_iam_policy_document.d"])
    assert document == {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["sts:AssumeRole"],
                "Principal": {
                    "Service": ["ec2.amazonaws.com"],
                    "AWS": [f"arn:aws:iam::{ACCT}:role/app"],
                },
                "Condition": {"StringEquals": {"aws:SourceAccount": [ACCT]}},
            }
        ],
    }
    assert any("statement 1 has no known actions" in n for n in plan.model.unknowns)
    empty = plan.resources["data.aws_iam_policy_document.none"]
    assert plan.document_from_blocks(empty) is None
    assert plan.attr(empty, "json") is None


def test_identity_ids_pass_arns_through() -> None:
    plan = _tp([])
    assert plan.identity_id("role", "arn:aws:iam::1:role/x") == "arn:aws:iam::1:role/x"
    assert plan.identity_id("role", "") is None


# -- Terraform: building ------------------------------------------------------------


def test_build_reports_what_it_cannot_know() -> None:
    boundary = "arn:aws:iam::aws:policy/PowerUserAccess"
    model = read_terraform_plan(
        _plan(
            [
                _res(
                    "aws_iam_role.r",
                    {
                        "name": "app",
                        "permissions_boundary": boundary,
                        "inline_policy": [{"policy": ADMIN_DOC}],
                    },
                ),
                _res("aws_iam_user.u", {"name": "dev"}),
                _res("aws_iam_group.g", {"name": "ops"}),
                _res("aws_iam_policy.unknown", {"name": "later"}),
                _res("aws_organizations_policy.scp", {"name": "guard"}),
                _res("aws_iam_policy_attachment.no_policy", {"roles": ["app"]}),
                _res(
                    "aws_iam_policy_attachment.ok",
                    {"policy_arn": boundary, "users": ["dev"], "groups": ["ops"]},
                ),
                _res("aws_iam_user_group_membership.no_user", {"groups": ["ops"]}),
                _res("aws_iam_group_membership.no_group", {"users": ["dev"]}),
                _res("aws_iam_group_membership.ok", {"group": "ops", "users": ["dev"]}),
                _res("aws_s3_bucket_policy.no_bucket", {"policy": ADMIN_DOC}),
                _res("aws_s3_bucket_policy.no_doc", {"bucket": "b"}),
                _res("aws_organizations_policy_attachment.later", {}),
            ]
        ),
        account=ACCT,
    )
    env = model.environment("iac")
    role = next(i for i in env.identities if i.name == "app")
    assert role.permission_boundary_id == boundary
    assert boundary in env.policies
    # An inline policy block without a name is not modeled.
    assert role.inline_policies == []
    user = next(i for i in env.identities if i.name == "dev")
    assert user.attached_policy_ids == [boundary]
    assert user.group_ids == [f"arn:aws:iam::{ACCT}:group/ops"]
    for message in (
        "aws_iam_policy.unknown.policy: policy document is not known",
        "aws_organizations_policy.scp.content: policy document is not known",
        "aws_iam_policy_attachment.no_policy: policy is not known at plan time",
        "aws_iam_user_group_membership.no_user: user is not known at plan time",
        "aws_iam_group_membership.no_group: group is not known at plan time",
        "aws_s3_bucket_policy.no_bucket: bucket is not known at plan time",
        "aws_organizations_policy_attachment.later: policy or target is not known",
    ):
        assert any(n.startswith(message) for n in model.unknowns), message


def test_remote_modules_are_not_searched_and_paths_outside_cwd_stay_absolute(
    tmp_path: Path,
) -> None:
    (tmp_path / "main.tf").write_text('resource "aws_iam_user" "u" {\n}\n', "utf-8")
    plan = _plan([_res("aws_iam_user.u", {"name": "dev"})])
    plan["configuration"]["root_module"]["module_calls"] = {
        "remote": {"source": "terraform-aws-modules/iam/aws", "module": {}}
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), "utf-8")
    model = read_terraform_plan(path, source_dir=tmp_path)
    where = model.locations[f"arn:aws:iam::{model.account}:user/dev"]
    assert where == (_display(tmp_path / "main.tf"), 1)
    assert Path(where[0]).is_absolute()


# -- The IaC model ------------------------------------------------------------------


def test_parse_document_shapes() -> None:
    model = IacModel(account=ACCT)
    assert parse_document({"Statement": []}, "a", model) == {"Statement": []}
    assert parse_document("[1]", "b", model) is None
    assert parse_document("{bad", "c", model) is None
    assert parse_document(None, "d", model) is None
    assert model.unknowns == [
        "b: policy document is not a JSON object",
        "c: policy document is not valid JSON",
        "d: policy document is not known at plan time; its grants are not analyzed",
    ]


def test_sensitivity_tags() -> None:
    assert _sensitivity({"Sensitivity": "pii"}) is Sensitivity.PII
    assert _sensitivity({"sensitivity": "top-secret"}) is Sensitivity.NONE
    assert _sensitivity({}) is Sensitivity.NONE


def test_attachments_of_undeclared_policies_and_deep_scps() -> None:
    model = IacModel(account=ACCT)
    role = model.add_identity(model_kind("role"), "app", trust=None)
    model.attach(role.identity_id, "arn:aws:iam::1:policy/elsewhere", source="a1")
    model.attach(role.identity_id, "arn:aws:iam::1:policy/elsewhere", source="a2")
    model.scps.append(ScpAttachment("p-deep", "ou-b", "scp1"))
    base = Environment(
        environment_id="base",
        accounts=[Account(account_id=ACCT, ou_path=["r-root", "ou-a", "ou-b"])],
    )
    env = model.environment("iac", base=base)
    app = next(i for i in env.identities if i.name == "app")
    assert app.attached_policy_ids == ["arn:aws:iam::1:policy/elsewhere"]
    assert any("is not defined here" in n for n in model.unknowns)
    account = env.accounts[0]
    assert account.scp_levels == [[], [], ["p-deep"]]


def model_kind(kind: str) -> Any:
    from trustmesh.ir.models import IdentityType

    return IdentityType(kind)


def test_location_of_falls_back_to_the_path_ends() -> None:
    model = IacModel(account=ACCT)
    model.locations = {"target": ("main.tf", 9), "policy-b": ("iam.tf", 4)}
    edge = SimpleNamespace(
        granted_by=[
            SimpleNamespace(policy_id="policy-a"),
            SimpleNamespace(policy_id="policy-b"),
        ],
        src="source",
        action="iam:PassRole",
        dst="target",
    )
    path = SimpleNamespace(edges=[edge], source_id="source", target_id="target")
    assert model.location_of(path) == ("iam.tf", 4)
    edge.granted_by = []
    assert model.location_of(path) == ("main.tf", 9)
    path.edges = []
    assert model.location_of(path) == ("main.tf", 9)


# -- CloudFormation -----------------------------------------------------------------


TEMPLATE = """
Resources:
  Builders:
    Type: AWS::IAM::Group
    Properties:
      GroupName: ops
  Person:
    Type: AWS::IAM::User
    Properties:
      UserName: ops
  Queue:
    Type: AWS::SQS::Queue
  Key:
    Type: AWS::KMS::Key
  App:
    Type: AWS::IAM::Role
    Properties:
      RoleName: !Join ["-", [app, svc]]
      Tags:
        - Key: shape
          Value: !Transform {Name: AWS::Include}
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: {Service: ec2.amazonaws.com}
            Action: sts:AssumeRole
      Policies:
        - PolicyName: broken
        - PolicyName: refs
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: sqs:SendMessage
                Resource:
                  - !Sub "arn:aws:sqs:us-east-1:111122223333:${Queue}"
                  - !Sub "arn:aws:kms:us-east-1:111122223333:key/${Key}"
                  - !Sub "arn:aws:iam::111122223333:role/${App}"
  Add:
    Type: AWS::IAM::UserToGroupAddition
    Properties:
      GroupName: ops
      Users: [ops, "arn:aws:iam::111122223333:user/external"]
  NoDocument:
    Type: AWS::S3::BucketPolicy
    Properties:
      Bucket: empty
  BucketPolicy:
    Type: AWS::S3::BucketPolicy
    Properties:
      Bucket: arn:aws:s3:::shared-data
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: {AWS: "arn:aws:iam::444455556666:root"}
            Action: s3:GetObject
            Resource: arn:aws:s3:::shared-data/*
"""


def test_cloudformation_short_forms_names_and_bucket_policies(tmp_path: Path) -> None:
    path = tmp_path / "template.yaml"
    path.write_text(TEMPLATE, "utf-8")
    model = read_cloudformation(path, account=ACCT)
    env = model.environment("cfn")
    role = next(i for i in env.identities if i.name == "app-svc")
    (inline,) = role.inline_policies
    assert inline.statements[0].resources == [
        f"arn:aws:sqs:us-east-1:{ACCT}:Queue",
        f"arn:aws:kms:us-east-1:{ACCT}:key/Key",
        f"arn:aws:iam::{ACCT}:role/app-svc",
    ]
    assert any("App.Policies: policy document is missing" in n for n in model.unknowns)
    user = next(
        i for i in env.identities if i.name == "ops" and ":user/" in i.identity_id
    )
    assert user.group_ids == [f"arn:aws:iam::{ACCT}:group/ops"]
    bucket = next(r for r in env.resources if r.arn == "arn:aws:s3:::shared-data")
    assert bucket.resource_policy_id or bucket.resource_policy


def test_a_template_that_is_not_a_mapping(tmp_path: Path) -> None:
    path = tmp_path / "list.yaml"
    path.write_text("- one\n- two\n", "utf-8")
    with pytest.raises(IacError):
        read_cloudformation(path)
