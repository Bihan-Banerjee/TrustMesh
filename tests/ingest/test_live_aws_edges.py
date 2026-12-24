"""Live AWS ingestion details: boundaries, tags, groups, trust, KMS, org reads."""

from __future__ import annotations

import json
from typing import Any, ClassVar

import pytest

boto3 = pytest.importorskip("boto3")
mock_aws = pytest.importorskip("moto").mock_aws

from trustmesh.ingest import live_aws, live_aws_org  # noqa: E402
from trustmesh.ingest.aws import parse_trust_statements  # noqa: E402
from trustmesh.ingest.live_aws import ingest_live_aws  # noqa: E402
from trustmesh.ir.models import PolicyKind  # noqa: E402

ACCOUNT = "123456789012"
READ_ONLY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}],
    }
)
EC2_TRUST = json.dumps(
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
)


@mock_aws
def test_boundaries_tags_groups_and_keys_are_read() -> None:
    session = boto3.Session(region_name="us-east-1")
    iam = session.client("iam")
    boundary = iam.create_policy(PolicyName="Boundary", PolicyDocument=READ_ONLY)[
        "Policy"
    ]["Arn"]
    iam.create_user(
        UserName="dev",
        PermissionsBoundary=boundary,
        Tags=[{"Key": "team", "Value": "data"}],
    )
    iam.create_role(
        RoleName="worker",
        AssumeRolePolicyDocument=EC2_TRUST,
        PermissionsBoundary=boundary,
        Tags=[{"Key": "owner", "Value": "ops"}],
    )
    shared = iam.create_policy(PolicyName="Shared", PolicyDocument=READ_ONLY)["Policy"][
        "Arn"
    ]
    iam.create_group(GroupName="builders")
    iam.attach_group_policy(GroupName="builders", PolicyArn=shared)
    iam.put_group_policy(
        GroupName="builders", PolicyName="inline", PolicyDocument=READ_ONLY
    )
    iam.add_user_to_group(GroupName="builders", UserName="dev")
    session.client("s3").create_bucket(Bucket="no-policy")
    real_client = session.client

    def client(name: str, **kwargs: Any) -> Any:
        made = real_client(name, **kwargs)
        if name == "iam":
            get_user = made.get_user

            def with_boundary(**args: Any) -> Any:
                # moto leaves user boundaries out; real IAM returns them here only.
                out = get_user(**args)
                out["User"]["PermissionsBoundary"] = {"PermissionsBoundaryArn": boundary}
                return out

            made.get_user = with_boundary
        return made

    session.client = client  # type: ignore[method-assign]
    kms = session.client("kms")
    for _ in range(3):
        kms.create_key(Description="data key")

    env = ingest_live_aws(session=session, include_resources=True)
    dev = env.identity_by_id(f"arn:aws:iam::{ACCOUNT}:user/dev")
    worker = env.identity_by_id(f"arn:aws:iam::{ACCOUNT}:role/worker")
    builders = env.identity_by_id(f"arn:aws:iam::{ACCOUNT}:group/builders")
    assert dev is not None and worker is not None and builders is not None
    assert dev.permission_boundary_id == boundary == worker.permission_boundary_id
    assert env.policies[boundary].kind is PolicyKind.BOUNDARY
    assert dev.tags == {"team": "data"} and worker.tags == {"owner": "ops"}
    assert builders.attached_policy_ids == [shared]
    assert [p.name for p in builders.inline_policies] == ["inline"]
    assert dev.group_ids == [builders.identity_id]
    assert not worker.externally_assumable
    keys = [r for r in env.resources if r.service == "kms"]
    assert len(keys) == 3 and all(k.resource_policy_id for k in keys)
    bucket = env.resource_by_arn("arn:aws:s3:::no-policy")
    assert bucket is not None and bucket.resource_policy_id is None


def test_kms_keys_are_read_across_pages_and_policy_errors_are_tolerated() -> None:
    class Pages:
        def paginate(self) -> Any:
            yield {"Keys": [{"KeyId": "k1", "KeyArn": "arn:aws:kms:us-east-1:1:key/k1"}]}
            yield {"Keys": [{"KeyId": "k2"}]}

    class Kms:
        def get_paginator(self, name: str) -> Pages:
            assert name == "list_keys"
            return Pages()

        def get_key_policy(self, KeyId: str, PolicyName: str) -> dict[str, Any]:
            raise RuntimeError("AccessDenied")

    session = type("S", (), {"client": lambda self, name: Kms()})()
    keys = live_aws._ingest_kms(session, "1", {})
    assert [(k.arn, k.resource_policy_id) for k in keys] == [
        ("arn:aws:kms:us-east-1:1:key/k1", None),
        ("arn:aws:kms:*:1:key/k2", None),
    ]


def test_boundary_records_without_an_arn_are_ignored() -> None:
    assert live_aws._boundary_id(None, {"PermissionsBoundaryType": "Policy"}, {}) is None
    assert live_aws._boundary_id(None, None, {}) is None


def test_externally_assumable_trust_shapes() -> None:
    def trust(principal: Any) -> Any:
        return parse_trust_statements(
            {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": principal,
                        "Action": "sts:AssumeRole",
                    }
                ]
            },
            role_id="r",
        )

    assert live_aws._externally_assumable(trust("*"), ACCOUNT)
    assert live_aws._externally_assumable(
        trust({"Federated": "token.actions.githubusercontent.com"}), ACCOUNT
    )
    assert not live_aws._externally_assumable(
        trust({"Service": "lambda.amazonaws.com"}), ACCOUNT
    )
    assert not live_aws._externally_assumable(
        trust({"AWS": f"arn:aws:iam::{ACCOUNT}:root"}), ACCOUNT
    )
    assert live_aws._tags(None) == {}
    assert live_aws._tags([{"Key": "a", "Value": "1"}, {"Key": "b"}]) == {"a": "1"}


# -- organization reads -------------------------------------------------------------


class FakeOrg:
    """An Organizations client answering from canned pages."""

    def __init__(
        self, pages: dict[str, list[dict[str, Any]]], failing: set[str] = frozenset()
    ) -> None:  # type: ignore[assignment]
        self.pages = pages
        self.failing = failing

    def get_paginator(self, operation: str) -> Any:
        outer = self

        class Paginator:
            def paginate(self, **kwargs: Any) -> Any:
                key = (
                    f"{operation}:{kwargs.get('ParentId') or kwargs.get('Filter') or ''}"
                )
                if key in outer.failing:
                    raise RuntimeError(f"{key} is not enabled")
                yield from outer.pages.get(key, [])

        return Paginator()

    def describe_policy(self, PolicyId: str) -> dict[str, Any]:
        return {"Policy": {"Content": {"Version": "2012-10-17", "Statement": []}}}


def test_suspended_accounts_are_skipped_and_rcps_may_be_disabled() -> None:
    org = FakeOrg(
        {
            "list_roots:": [{"Roots": [{"Id": "r-1"}]}],
            "list_accounts_for_parent:r-1": [
                {
                    "Accounts": [
                        {"Id": "111", "Name": "live"},
                        {"Id": "222", "Status": "SUSPENDED"},
                    ]
                }
            ],
            "list_policies:SERVICE_CONTROL_POLICY": [{"Policies": []}],
        },
        failing={"list_policies:RESOURCE_CONTROL_POLICY"},
    )
    units, accounts = live_aws_org.read_tree(org)
    assert [u.name for u in units] == ["Root"]
    assert [a.account_id for a in accounts] == ["111"]
    policies, targets = live_aws_org.read_control_policies(org)
    assert policies == {} and targets == {}


def test_a_failing_scp_listing_is_an_error() -> None:
    org = FakeOrg({}, failing={"list_policies:SERVICE_CONTROL_POLICY"})
    with pytest.raises(RuntimeError, match="not enabled"):
        live_aws_org.read_control_policies(org)


def test_selection_matches_names_of_units_that_have_them() -> None:
    from trustmesh.ir.models import OrganizationalUnit

    units = {
        "ou-a": OrganizationalUnit(ou_id="ou-a", name="prod"),
        "ou-b": OrganizationalUnit(ou_id="ou-b", name=""),
    }
    member = live_aws_org.OrgAccount("111", "app", ("r-1", "ou-a", "ou-b"))
    assert live_aws_org._selected(member, units, ["prod"], [])
    assert live_aws_org._selected(member, units, ["ou-b"], [])
    assert not live_aws_org._selected(member, units, [], ["prod"])


def test_error_descriptions() -> None:
    class Coded(Exception):
        response: ClassVar[dict[str, Any]] = {
            "Error": {"Code": "AccessDenied", "Message": "nope"}
        }

    class Uncoded(Exception):
        response: ClassVar[dict[str, Any]] = {"Error": {}}

    assert live_aws_org._describe_error(Coded()) == "AccessDenied: nope"
    assert live_aws_org._describe_error(Uncoded("boom")) == "Uncoded: boom"
    assert live_aws_org._describe_error(ValueError("bad")) == "ValueError: bad"


def test_policy_documents_in_every_shape_aws_accepts() -> None:
    from trustmesh.ingest.aws import parse_policy_document

    policy = parse_policy_document(
        {
            "Statement": {
                "Effect": "Allow",
                "Action": 7,
                "Principal": {
                    "AWS": ["444455556666", "arn:aws:iam::1:user/a"],
                    "Service": "ec2.amazonaws.com",
                },
                "Condition": {
                    "StringEquals": "not-a-mapping",
                    "Bool": {"aws:SecureTransport": True},
                },
            }
        },
        policy_id="p",
        name="p",
        kind=PolicyKind.RESOURCE,
    )
    (stmt,) = policy.statements
    assert stmt.actions == ["7"]
    assert stmt.principals == [
        "arn:aws:iam::444455556666:root",
        "arn:aws:iam::1:user/a",
        "Service:ec2.amazonaws.com",
    ]
    assert [(c.operator, c.values) for c in stmt.conditions] == [("Bool", ["True"])]
    listed = parse_policy_document(
        {
            "Statement": [
                {"Effect": "Deny", "NotPrincipal": ["a", "b"], "Condition": "x"},
                {"Principal": 5},
            ]
        },
        policy_id="q",
        name="q",
        kind=PolicyKind.RESOURCE,
    )
    assert listed.statements[0].not_principals == ["a", "b"]
    assert listed.statements[0].conditions == []
    assert listed.statements[1].principals == ["5"]
