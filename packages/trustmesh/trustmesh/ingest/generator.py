"""Deterministic synthetic organization generator for scale testing.

Produces a valid :class:`Environment` with a target number of identities, built
to be realistic and sparse: most principals have narrow, resource-scoped
permissions, a small constant number of admin roles hold AdministratorAccess, and
assume-role trusts reference specific principals so they form sparse chains rather
than a dense mesh. A controlled number of escalation setups are injected so the
analyzer has real paths to find at every scale.

Sparsity is deliberate. It mirrors real accounts and keeps graph construction
close to linear, so the benchmark measures the engine rather than a pathological
all-to-all input. The generator is seeded, so a given size always produces the
same environment.
"""

from __future__ import annotations

import random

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
)

ACCOUNT = "200000000000"
_ADMIN_ROLES = 3  # kept constant so broad principals do not scale with size


def generate_environment(
    n_identities: int = 1000,
    *,
    seed: int = 0,
    escalation_density: float = 0.01,
    environment_id: str | None = None,
) -> Environment:
    """Generate a synthetic environment with ``n_identities`` principals."""

    rng = random.Random(seed)
    policies: dict[str, Policy] = {}

    admin_managed = _register(
        policies,
        parse_policy_document(
            {
                "Statement": [
                    {"Sid": "Admin", "Effect": "Allow", "Action": "*", "Resource": "*"}
                ]
            },
            policy_id="arn:aws:iam::aws:policy/AdministratorAccess",
            name="AdministratorAccess",
            kind=PolicyKind.MANAGED,
        ),
    )

    identities: list[Identity] = []

    admin_role_arns: list[str] = []
    for i in range(_ADMIN_ROLES):
        arn = _role_arn(f"admin-{i}")
        admin_role_arns.append(arn)
        identities.append(
            Identity(
                identity_id=arn,
                name=f"admin-{i}",
                type=IdentityType.ROLE,
                account=ACCOUNT,
                attached_policy_ids=[admin_managed],
            )
        )

    remaining = max(0, n_identities - _ADMIN_ROLES)
    for i in range(remaining):
        if i % 3 == 0:
            identities.append(_make_role(i, rng))
        else:
            identities.append(_make_user(i, rng))

    _wire_benign_trusts(identities, rng)
    _inject_escalations(identities, admin_role_arns, escalation_density, rng)

    resources = _make_resources(policies)

    return Environment(
        environment_id=environment_id or f"synthetic-{n_identities}",
        name=f"synthetic org ({n_identities} identities)",
        accounts=[Account(account_id=ACCOUNT, name="synthetic")],
        identities=identities,
        resources=resources,
        policies=policies,
    )


def _make_user(index: int, rng: random.Random) -> Identity:
    arn = _user_arn(f"user-{index}")
    bucket = f"arn:aws:s3:::team-bucket-{index % 50}"
    inline = InlinePolicy(
        name="baseline",
        statements=parse_policy_document(
            {
                "Statement": [
                    {
                        "Sid": "ReadOwnBucket",
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:ListBucket"],
                        "Resource": [bucket, f"{bucket}/*"],
                    }
                ]
            },
            policy_id=f"{arn}::baseline",
            name="baseline",
            kind=PolicyKind.INLINE,
            attached_to=arn,
        ).statements,
    )
    return Identity(
        identity_id=arn,
        name=f"user-{index}",
        type=IdentityType.USER,
        account=ACCOUNT,
        inline_policies=[inline],
    )


def _make_role(index: int, rng: random.Random) -> Identity:
    arn = _role_arn(f"svc-{index}")
    inline = InlinePolicy(
        name="baseline",
        statements=parse_policy_document(
            {
                "Statement": [
                    {
                        "Sid": "DescribeOnly",
                        "Effect": "Allow",
                        "Action": ["ec2:DescribeInstances", "cloudwatch:GetMetricData"],
                        "Resource": "*",
                    }
                ]
            },
            policy_id=f"{arn}::baseline",
            name="baseline",
            kind=PolicyKind.INLINE,
            attached_to=arn,
        ).statements,
    )
    return Identity(
        identity_id=arn,
        name=f"svc-{index}",
        type=IdentityType.ROLE,
        account=ACCOUNT,
        inline_policies=[inline],
    )


def _wire_benign_trusts(identities: list[Identity], rng: random.Random) -> None:
    """Give some roles a trust policy naming one specific earlier principal."""

    users = [i for i in identities if i.type is IdentityType.USER]
    roles = [i for i in identities if i.type is IdentityType.ROLE and "svc-" in i.name]
    if not users:
        return
    for role in roles:
        if rng.random() < 0.5:
            trusted = rng.choice(users)
            doc = {
                "Statement": [
                    {
                        "Sid": "TrustUser",
                        "Effect": "Allow",
                        "Principal": {"AWS": trusted.identity_id},
                        "Action": "sts:AssumeRole",
                    }
                ]
            }
            role.trust_policy = parse_trust_statements(doc, role_id=role.identity_id)


def _inject_escalations(
    identities: list[Identity],
    admin_role_arns: list[str],
    density: float,
    rng: random.Random,
) -> None:
    """Inject a bounded number of real escalation setups."""

    users = [i for i in identities if i.type is IdentityType.USER]
    svc_roles = [
        i for i in identities if i.type is IdentityType.ROLE and "svc-" in i.name
    ]
    count = max(1, int(len(identities) * density))

    # Self-attach users.
    for user in rng.sample(users, min(count, len(users))):
        user.inline_policies.append(
            InlinePolicy(
                name="self-service",
                statements=parse_policy_document(
                    {
                        "Statement": [
                            {
                                "Sid": "SelfAttach",
                                "Effect": "Allow",
                                "Action": "iam:AttachUserPolicy",
                                "Resource": user.identity_id,
                            }
                        ]
                    },
                    policy_id=f"{user.identity_id}::self-service",
                    name="self-service",
                    kind=PolicyKind.INLINE,
                    attached_to=user.identity_id,
                ).statements,
            )
        )

    # PassRole plus Lambda roles that can reach an admin role.
    admin = admin_role_arns[0]
    for role in rng.sample(svc_roles, min(count, len(svc_roles))):
        role.inline_policies.append(
            InlinePolicy(
                name="deployer",
                statements=parse_policy_document(
                    {
                        "Statement": [
                            {
                                "Sid": "PassAdmin",
                                "Effect": "Allow",
                                "Action": "iam:PassRole",
                                "Resource": admin,
                            },
                            {
                                "Sid": "MakeLambda",
                                "Effect": "Allow",
                                "Action": "lambda:CreateFunction",
                                "Resource": "*",
                            },
                        ]
                    },
                    policy_id=f"{role.identity_id}::deployer",
                    name="deployer",
                    kind=PolicyKind.INLINE,
                    attached_to=role.identity_id,
                ).statements,
            )
        )


def _make_resources(policies: dict[str, Policy]) -> list[Resource]:
    data_lake = "arn:aws:s3:::synthetic-data-lake"
    resource_policy = _register(
        policies,
        parse_policy_document(
            {
                "Statement": [
                    {
                        "Sid": "AccountWide",
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
                        "Action": "s3:*",
                        "Resource": [data_lake, f"{data_lake}/*"],
                    }
                ]
            },
            policy_id=f"{data_lake}::resource-policy",
            name="data-lake-resource-policy",
            kind=PolicyKind.RESOURCE,
            attached_to=data_lake,
        ),
    )
    return [
        Resource(
            arn=data_lake,
            name="synthetic-data-lake",
            service="s3",
            resource_type="bucket",
            account=ACCOUNT,
            sensitivity=Sensitivity.PII,
            resource_policy_id=resource_policy,
        ),
        Resource(
            arn=f"arn:aws:kms:us-east-1:{ACCOUNT}:key/synthetic",
            name="synthetic-cmk",
            service="kms",
            resource_type="key",
            account=ACCOUNT,
            sensitivity=Sensitivity.SECRETS,
        ),
    ]


def _register(policies: dict[str, Policy], policy: Policy) -> str:
    policies[policy.policy_id] = policy
    return policy.policy_id


def _user_arn(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:user/{name}"


def _role_arn(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:role/{name}"
