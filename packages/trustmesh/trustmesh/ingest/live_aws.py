"""Read-only live ingestion from a real AWS account via boto3.

This is the opt-in path that turns TrustMesh from a fixtures tool into one that
analyzes a real account. It only ever reads (``list_*`` / ``get_*``), and it is
scoped entirely by the credentials the caller provides, so it cannot change
anything. The result is a normal :class:`Environment`, so everything downstream
(graph, reachability, risk, remediation) is unchanged.

boto3 is an optional dependency (the ``aws`` extra); importing this module without
it raises a clear error. The test suite exercises every call against ``moto``, a
faithful in-memory AWS mock, so no real account is touched in CI.
"""

from __future__ import annotations

import json
import urllib.parse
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
    Statement,
)


def _require_boto3() -> Any:
    try:
        import boto3
    except ImportError as exc:
        raise ImportError(
            "live AWS ingestion needs the 'aws' extra: pip install 'trustmesh[aws]'"
        ) from exc
    return boto3


def _decode_document(document: Any) -> dict[str, Any]:
    """IAM returns policy documents as a dict or a URL-encoded JSON string."""

    if isinstance(document, dict):
        return document
    parsed: dict[str, Any] = json.loads(urllib.parse.unquote(str(document)))
    return parsed


def ingest_live_aws(
    *,
    session: Any = None,
    profile: str | None = None,
    region: str | None = None,
    include_resources: bool = False,
    environment_id: str | None = None,
) -> Environment:
    """Read an AWS account's IAM configuration into an :class:`Environment`.

    Pass a boto3 ``session`` (the tests pass a moto-backed one) or a ``profile`` /
    ``region`` to build one. With ``include_resources`` it also reads S3 bucket and
    KMS key policies as resources.
    """

    boto3 = _require_boto3()
    if session is None:
        session = boto3.Session(profile_name=profile, region_name=region)

    iam = session.client("iam")
    account_id = session.client("sts").get_caller_identity()["Account"]

    managed: dict[str, Policy] = {}
    identities: list[Identity] = []

    identities.extend(_ingest_groups(iam, account_id, managed))
    identities.extend(_ingest_users(iam, account_id, managed))
    identities.extend(_ingest_roles(iam, account_id, managed))

    resources: list[Resource] = []
    if include_resources:
        resources = _ingest_resources(session, account_id, managed)

    return Environment(
        environment_id=environment_id or f"aws-{account_id}",
        name=f"AWS account {account_id}",
        accounts=[Account(account_id=account_id, name="aws")],
        identities=identities,
        resources=resources,
        policies=managed,
    )


def _managed_policy(
    iam: Any, arn: str, cache: dict[str, Policy], kind: PolicyKind
) -> str:
    if arn not in cache:
        meta = iam.get_policy(PolicyArn=arn)["Policy"]
        version = iam.get_policy_version(
            PolicyArn=arn, VersionId=meta["DefaultVersionId"]
        )["PolicyVersion"]["Document"]
        cache[arn] = parse_policy_document(
            _decode_document(version),
            policy_id=arn,
            name=meta["PolicyName"],
            kind=kind,
        )
    return arn


def _inline_policies(
    iam: Any, list_op: str, get_op: str, name_key: str, name: str
) -> list[InlinePolicy]:
    inlines: list[InlinePolicy] = []
    paginator = iam.get_paginator(list_op)
    for page in paginator.paginate(**{name_key: name}):
        for policy_name in page["PolicyNames"]:
            document = getattr(iam, get_op)(
                **{name_key: name, "PolicyName": policy_name}
            )["PolicyDocument"]
            parsed = parse_policy_document(
                _decode_document(document),
                policy_id=f"inline::{policy_name}",
                name=policy_name,
                kind=PolicyKind.INLINE,
            )
            inlines.append(InlinePolicy(name=policy_name, statements=parsed.statements))
    return inlines


def _boundary_id(
    iam: Any, boundary: dict[str, Any] | None, cache: dict[str, Policy]
) -> str | None:
    if not boundary:
        return None
    arn = boundary.get("PermissionsBoundaryArn")
    if not arn:
        return None
    return _managed_policy(iam, arn, cache, PolicyKind.BOUNDARY)


def _ingest_users(iam: Any, account: str, cache: dict[str, Policy]) -> list[Identity]:
    users: list[Identity] = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            attached = [
                _managed_policy(iam, p["PolicyArn"], cache, PolicyKind.MANAGED)
                for p in iam.list_attached_user_policies(UserName=name)[
                    "AttachedPolicies"
                ]
            ]
            groups = [g["Arn"] for g in iam.list_groups_for_user(UserName=name)["Groups"]]
            # ListUsers leaves out the boundary and the tags: GetUser has them.
            detail = iam.get_user(UserName=name)["User"]
            boundary = _boundary_id(iam, detail.get("PermissionsBoundary"), cache)
            users.append(
                Identity(
                    identity_id=user["Arn"],
                    name=name,
                    type=IdentityType.USER,
                    account=account,
                    tags=_tags(detail.get("Tags")),
                    attached_policy_ids=attached,
                    inline_policies=_inline_policies(
                        iam, "list_user_policies", "get_user_policy", "UserName", name
                    ),
                    group_ids=groups,
                    permission_boundary_id=boundary,
                )
            )
    return users


def _ingest_roles(iam: Any, account: str, cache: dict[str, Policy]) -> list[Identity]:
    roles: list[Identity] = []
    for page in iam.get_paginator("list_roles").paginate():
        for role in page["Roles"]:
            name = role["RoleName"]
            attached = [
                _managed_policy(iam, p["PolicyArn"], cache, PolicyKind.MANAGED)
                for p in iam.list_attached_role_policies(RoleName=name)[
                    "AttachedPolicies"
                ]
            ]
            trust = parse_trust_statements(
                _decode_document(role["AssumeRolePolicyDocument"]),
                role_id=role["Arn"],
            )
            # ListRoles leaves out the boundary and the tags: GetRole has them.
            detail = iam.get_role(RoleName=name)["Role"]
            boundary = _boundary_id(iam, detail.get("PermissionsBoundary"), cache)
            roles.append(
                Identity(
                    identity_id=role["Arn"],
                    name=name,
                    type=IdentityType.ROLE,
                    account=account,
                    tags=_tags(detail.get("Tags")),
                    attached_policy_ids=attached,
                    inline_policies=_inline_policies(
                        iam, "list_role_policies", "get_role_policy", "RoleName", name
                    ),
                    trust_policy=trust,
                    permission_boundary_id=boundary,
                    externally_assumable=_externally_assumable(trust, account),
                )
            )
    return roles


def _ingest_groups(iam: Any, account: str, cache: dict[str, Policy]) -> list[Identity]:
    groups: list[Identity] = []
    for page in iam.get_paginator("list_groups").paginate():
        for group in page["Groups"]:
            name = group["GroupName"]
            attached = [
                _managed_policy(iam, p["PolicyArn"], cache, PolicyKind.MANAGED)
                for p in iam.list_attached_group_policies(GroupName=name)[
                    "AttachedPolicies"
                ]
            ]
            groups.append(
                Identity(
                    identity_id=group["Arn"],
                    name=name,
                    type=IdentityType.GROUP,
                    account=account,
                    attached_policy_ids=attached,
                    inline_policies=_inline_policies(
                        iam, "list_group_policies", "get_group_policy", "GroupName", name
                    ),
                )
            )
    return groups


def _externally_assumable(trust: list[Statement], account: str) -> bool:
    for statement in trust:
        for principal in statement.principals:
            if principal == "*":
                return True
            if principal.startswith("Federated:"):
                return True
            if principal.startswith("Service:"):
                continue
            parts = principal.split(":")
            if len(parts) >= 5 and parts[4] and parts[4] != account:
                return True
    return False


def _tags(raw: Any) -> dict[str, str]:
    if not raw:
        return {}
    return {t["Key"]: t["Value"] for t in raw if "Key" in t and "Value" in t}


_SENSITIVE_BUCKET_HINTS = ("pii", "finance", "secret", "prod", "backup")


def _ingest_resources(
    session: Any, account: str, cache: dict[str, Policy]
) -> list[Resource]:
    resources: list[Resource] = []
    resources.extend(_ingest_s3(session, account, cache))
    resources.extend(_ingest_kms(session, account, cache))
    return resources


def _ingest_s3(session: Any, account: str, cache: dict[str, Policy]) -> list[Resource]:
    s3 = session.client("s3")
    out: list[Resource] = []
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        arn = f"arn:aws:s3:::{name}"
        policy_id = None
        try:
            document = s3.get_bucket_policy(Bucket=name)["Policy"]
            cache[f"{arn}::resource-policy"] = parse_policy_document(
                _decode_document(document),
                policy_id=f"{arn}::resource-policy",
                name=f"{name}-bucket-policy",
                kind=PolicyKind.RESOURCE,
                attached_to=arn,
            )
            policy_id = f"{arn}::resource-policy"
        except Exception:
            policy_id = None
        sensitivity = (
            Sensitivity.PII
            if any(h in name.lower() for h in _SENSITIVE_BUCKET_HINTS)
            else Sensitivity.NONE
        )
        out.append(
            Resource(
                arn=arn,
                name=name,
                service="s3",
                resource_type="bucket",
                account=account,
                sensitivity=sensitivity,
                resource_policy_id=policy_id,
            )
        )
    return out


def _ingest_kms(session: Any, account: str, cache: dict[str, Policy]) -> list[Resource]:
    kms = session.client("kms")
    out: list[Resource] = []
    keys = (k for page in kms.get_paginator("list_keys").paginate() for k in page["Keys"])
    for key in keys:
        key_id = key["KeyId"]
        arn = key.get("KeyArn", f"arn:aws:kms:*:{account}:key/{key_id}")
        policy_id = None
        try:
            document = kms.get_key_policy(KeyId=key_id, PolicyName="default")["Policy"]
            cache[f"{arn}::resource-policy"] = parse_policy_document(
                _decode_document(document),
                policy_id=f"{arn}::resource-policy",
                name=f"{key_id}-key-policy",
                kind=PolicyKind.RESOURCE,
                attached_to=arn,
            )
            policy_id = f"{arn}::resource-policy"
        except Exception:
            policy_id = None
        out.append(
            Resource(
                arn=arn,
                name=key_id,
                service="kms",
                resource_type="key",
                account=account,
                sensitivity=Sensitivity.SECRETS,
                resource_policy_id=policy_id,
            )
        )
    return out
