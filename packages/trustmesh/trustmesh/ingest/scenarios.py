"""Programmatic builders for synthetic, deliberately vulnerable environments.

Each builder returns a fully formed :class:`Environment` containing one or more
classic, published privilege-escalation setups. Building them in Python (rather
than hand-writing IR JSON) keeps the seeded ARNs and policy references
consistent, and lets the same code both emit JSON fixtures and drive tests.

The starter org intentionally contains these escalation setups:
  1. iam:AttachUserPolicy self-attach   (a low-privilege user grants itself admin)
  2. iam:PassRole + lambda:CreateFunction (a CI role passes an admin role to Lambda)
  3. cross-account role assumption       (an external principal can assume a role)
  4. over-broad S3 resource policy       (a PII bucket grants s3:* to the account)
"""

from __future__ import annotations

from typing import Any

from trustmesh.ingest.aws import parse_policy_document, parse_trust_statements
from trustmesh.ir.models import (
    Account,
    Environment,
    Identity,
    IdentityType,
    InlinePolicy,
    Policy,
    PolicyKind,
    Resource,
    Sensitivity,
    TrustRelationship,
)

ACCOUNT = "111122223333"
PARTNER_ACCOUNT = "999988887777"


def _iam_arn(account: str, tail: str) -> str:
    return f"arn:aws:iam::{account}:{tail}"


def build_starter_org() -> Environment:
    """Build the primary starter environment used across the docs and tests."""

    policies: dict[str, Policy] = {}

    def register(policy: Policy) -> str:
        policies[policy.policy_id] = policy
        return policy.policy_id

    admin_role_arn = _iam_arn(ACCOUNT, "role/admin")
    ci_role_arn = _iam_arn(ACCOUNT, "role/ci-deployer")
    partner_role_arn = _iam_arn(ACCOUNT, "role/partner-access")
    alice_arn = _iam_arn(ACCOUNT, "user/alice")
    data_lake_arn = "arn:aws:s3:::acme-data-lake"
    kms_key_arn = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/2f9d"

    # AWS-managed AdministratorAccess, the escalation sink.
    admin_managed = register(
        parse_policy_document(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "AdminAll", "Effect": "Allow", "Action": "*", "Resource": "*"}
                ],
            },
            policy_id="arn:aws:iam::aws:policy/AdministratorAccess",
            name="AdministratorAccess",
            kind=PolicyKind.MANAGED,
        )
    )

    # Setup 1: alice can attach any managed policy to herself.
    alice_inline = InlinePolicy(
        name="self-service-iam",
        statements=parse_policy_document(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "SelfAttach",
                        "Effect": "Allow",
                        "Action": ["iam:AttachUserPolicy", "iam:ListPolicies"],
                        "Resource": alice_arn,
                    }
                ],
            },
            policy_id=f"{alice_arn}::self-service-iam",
            name="self-service-iam",
            kind=PolicyKind.INLINE,
            attached_to=alice_arn,
        ).statements,
    )

    # Setup 2: ci-deployer can pass the admin role and create a Lambda function.
    ci_managed = register(
        parse_policy_document(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "PassAdminRole",
                        "Effect": "Allow",
                        "Action": "iam:PassRole",
                        "Resource": admin_role_arn,
                    },
                    {
                        "Sid": "CreateLambda",
                        "Effect": "Allow",
                        "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"],
                        "Resource": "*",
                    },
                ],
            },
            policy_id=_iam_arn(ACCOUNT, "policy/ci-deployer-permissions"),
            name="ci-deployer-permissions",
            kind=PolicyKind.MANAGED,
            attached_to=ci_role_arn,
        )
    )

    # Setup 4: over-broad resource policy on a PII bucket.
    data_lake_resource_policy = register(
        parse_policy_document(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AccountWideS3",
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
                        "Action": "s3:*",
                        "Resource": [data_lake_arn, f"{data_lake_arn}/*"],
                    }
                ],
            },
            policy_id=f"{data_lake_arn}::resource-policy",
            name="data-lake-resource-policy",
            kind=PolicyKind.RESOURCE,
            attached_to=data_lake_arn,
        )
    )

    # Trust policies.
    ci_trust_doc: dict[str, Any] = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowAliceAssume",
                "Effect": "Allow",
                "Principal": {"AWS": alice_arn},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    admin_trust_doc: dict[str, Any] = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowCiAssume",
                "Effect": "Allow",
                "Principal": {"AWS": ci_role_arn},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    # Setup 3: partner-access trusts an external account (externally assumable).
    partner_trust_doc: dict[str, Any] = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowCrossAccount",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{PARTNER_ACCOUNT}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }

    identities = [
        Identity(
            identity_id=alice_arn,
            name="alice",
            type=IdentityType.USER,
            account=ACCOUNT,
            tags={"team": "data"},
            inline_policies=[alice_inline],
        ),
        Identity(
            identity_id=ci_role_arn,
            name="ci-deployer",
            type=IdentityType.ROLE,
            account=ACCOUNT,
            attached_policy_ids=[ci_managed],
            trust_policy=parse_trust_statements(ci_trust_doc, role_id=ci_role_arn),
        ),
        Identity(
            identity_id=admin_role_arn,
            name="admin",
            type=IdentityType.ROLE,
            account=ACCOUNT,
            attached_policy_ids=[admin_managed],
            trust_policy=parse_trust_statements(admin_trust_doc, role_id=admin_role_arn),
        ),
        Identity(
            identity_id=partner_role_arn,
            name="partner-access",
            type=IdentityType.ROLE,
            account=ACCOUNT,
            attached_policy_ids=[admin_managed],
            trust_policy=parse_trust_statements(
                partner_trust_doc, role_id=partner_role_arn
            ),
            externally_assumable=True,
        ),
    ]

    trusts = [
        TrustRelationship(
            from_principal=alice_arn,
            to_role=ci_role_arn,
            sid="AllowAliceAssume",
        ),
        TrustRelationship(
            from_principal=ci_role_arn,
            to_role=admin_role_arn,
            sid="AllowCiAssume",
        ),
        TrustRelationship(
            from_principal=f"arn:aws:iam::{PARTNER_ACCOUNT}:root",
            to_role=partner_role_arn,
            sid="AllowCrossAccount",
            cross_account=True,
        ),
    ]

    resources = [
        Resource(
            arn=data_lake_arn,
            name="acme-data-lake",
            service="s3",
            resource_type="bucket",
            account=ACCOUNT,
            sensitivity=Sensitivity.PII,
            resource_policy_id=data_lake_resource_policy,
            tags={"classification": "pii"},
        ),
        Resource(
            arn=kms_key_arn,
            name="data-lake-cmk",
            service="kms",
            resource_type="key",
            account=ACCOUNT,
            sensitivity=Sensitivity.SECRETS,
            tags={"classification": "secrets"},
        ),
    ]

    return Environment(
        environment_id="starter-org",
        name="TrustMesh starter organization",
        captured_at="2026-09-24T00:00:00Z",
        accounts=[Account(account_id=ACCOUNT, name="acme-prod")],
        identities=identities,
        resources=resources,
        policies=policies,
        trusts=trusts,
    )


BUILDERS = {
    "starter-org": build_starter_org,
}
