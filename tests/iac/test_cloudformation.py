"""CloudFormation template scanning."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from trustmesh.iac import IacError, read_cloudformation
from trustmesh.risk import score_environment

FIXTURE = Path(__file__).parent / "fixtures" / "cfn" / "template.yaml"
ACCT = "111122223333"


def test_fixture_template() -> None:
    model = read_cloudformation(FIXTURE, account=ACCT)
    env = model.environment("cfn")
    by_name = {i.name: i for i in env.identities}
    assert set(by_name) == {"app-prod", "developer", "Builders", "partner"}
    assert by_name["developer"].group_ids == [f"arn:aws:iam::{ACCT}:group/Builders"]
    assert by_name["app-prod"].attached_policy_ids == [
        f"arn:aws:iam::{ACCT}:policy/read-data",
        "arn:aws:iam::aws:policy/AdministratorAccess",
    ]
    read = env.policies[f"arn:aws:iam::{ACCT}:policy/read-data"]
    assert read.statements[0].resources == ["arn:aws:s3:::acme-prod-records/*"]
    builders = by_name["Builders"].inline_policies[0].statements
    assert builders[1].resources == [f"arn:aws:iam::{ACCT}:role/app-prod", "*"]
    assert builders[0].resources == [f"arn:aws:iam::{ACCT}:policy/read-data"]
    assert env.resources[0].arn == "arn:aws:s3:::acme-prod-records"
    assert len(model.unknowns) == 2 and "ExternalPartner" in model.unknowns[0]

    _, scored = score_environment(env)
    assert [
        (s.path.source_id.rsplit("/", 1)[-1], s.path.target_id.rsplit("/", 1)[-1])
        for s in scored
    ] == [("developer", "app-prod")]
    file, line = model.location_of(scored[0].path, env)  # type: ignore[misc]
    assert file.endswith("template.yaml")
    assert FIXTURE.read_text("utf-8").splitlines()[line - 1].strip() == "BuildersPolicy:"


def test_json_template_and_intrinsics(tmp_path: Path) -> None:
    template = {
        "Parameters": {"Suffix": {"Type": "String", "Default": "x"}},
        "Resources": {
            "Key": {
                "Type": "AWS::KMS::Key",
                "Properties": {
                    "KeyPolicy": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {
                                    "AWS": {
                                        "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"
                                    }
                                },
                                "Action": "kms:*",
                                "Resource": "*",
                            }
                        ],
                    }
                },
            },
            "Role": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "RoleName": {"Fn::Join": ["-", ["svc", {"Ref": "Suffix"}]]},
                    "Path": "/apps/",
                    "AssumeRolePolicyDocument": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"Service": "ec2.amazonaws.com"},
                                    "Action": "sts:AssumeRole",
                                }
                            ],
                        }
                    ),
                    "PermissionsBoundary": "arn:aws:iam::aws:policy/PowerUserAccess",
                    "Tags": [{"Key": "team", "Value": {"Ref": "AWS::Region"}}],
                },
            },
            "Attach": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyName": {"Fn::Sub": ["${A}-pol", {"A": "inline"}]},
                    "Roles": [{"Ref": "Role"}],
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "kms:Decrypt",
                                "Resource": {"Fn::GetAtt": ["Key", "Arn"]},
                            }
                        ],
                    },
                },
            },
            "Add": {
                "Type": "AWS::IAM::UserToGroupAddition",
                "Properties": {"GroupName": "ops", "Users": ["bob"]},
            },
            "Broken": {
                "Type": "AWS::IAM::ManagedPolicy",
                "Properties": {
                    "PolicyDocument": "{not json",
                    "Roles": [{"Ref": "Nowhere"}],
                },
            },
            "Cond": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyDocument": {"Fn::If": ["c", {}, {}]},
                    "Users": ["bob"],
                },
            },
            "Missing": {"Type": "AWS::IAM::Policy", "Properties": {"Users": ["bob"]}},
            "Odd": {
                "Type": "AWS::IAM::Policy",
                "Properties": {
                    "PolicyName": "odd",
                    "Users": ["bob"],
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "sns:Publish",
                                "Resource": {"Fn::GetAtt": ["Ghost", "Arn"]},
                            }
                        ],
                    },
                },
            },
        },
    }
    path = tmp_path / "t.json"
    path.write_text(json.dumps(template, indent=2), "utf-8")
    model = read_cloudformation(path, account=ACCT, region="eu-west-1")
    env = model.environment("x")
    role = env.identity_by_id(f"arn:aws:iam::{ACCT}:role/apps/svc-x")
    assert role is not None and role.tags == {"team": "eu-west-1"}
    assert role.permission_boundary_id == "arn:aws:iam::aws:policy/PowerUserAccess"
    assert "arn:aws:iam::aws:policy/PowerUserAccess" in env.policies
    assert role.inline_policies[0].name == "inline-pol"
    assert role.inline_policies[0].statements[0].resources == [
        f"arn:aws:kms:eu-west-1:{ACCT}:key/Key"
    ]
    assert env.resources[0].resource_policy_id
    assert model.locations[f"arn:aws:iam::{ACCT}:role/apps/svc-x"][1] > 1
    notes = " | ".join(model.unknowns)
    for expected in (
        "not valid JSON",
        "Fn::If is not evaluated",
        "policy document is missing",
        "Ghost.Arn names nothing",
        "Ref Nowhere names nothing",
    ):
        assert expected in notes, expected
    assert any("bob" in n for n in model.unknowns)  # the group "ops" is not created here


def test_errors(tmp_path: Path) -> None:
    with pytest.raises(IacError, match="could not read"):
        read_cloudformation(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("Resources: [unclosed", "utf-8")
    with pytest.raises(IacError, match="not valid YAML"):
        read_cloudformation(bad)
    empty = tmp_path / "empty.yaml"
    empty.write_text("Description: nothing\n", "utf-8")
    with pytest.raises(IacError, match="no Resources"):
        read_cloudformation(empty)
