"""Experimental GCP IAM ingestor: map a Cloud IAM policy export into the shared
TrustMesh IR.

GCP IAM is a set of bindings, each granting one role (``roles/owner``) to a list
of members (``user:a@x.com``, ``serviceAccount:svc@...``, ``group:...``). This maps
each distinct member to an identity and each binding to an inline policy granting
that role on the project resource, so a GCP project flows through the same graph
builder and visualization as AWS.

Scope and honesty: like the Azure ingestor, this maps *structure*, not GCP's
evaluation semantics. A GCP role name stands in for its (large) permission set
rather than being expanded, and the AWS-specific escalation technique matchers do
not interpret GCP roles yet. The input is a plain dict (the JSON from
``gcloud projects get-iam-policy <project> --format=json``) so no GCP SDK is
required.

Expected input shape::

    {
      "project_id": "my-project",
      "bindings": [
        {"role": "roles/owner",
         "members": ["user:alice@example.com",
                     "serviceAccount:ci@my-project.iam.gserviceaccount.com"]}
      ]
    }
"""

from __future__ import annotations

from typing import Any

from trustmesh.ir.models import (
    Account,
    Effect,
    Environment,
    Identity,
    IdentityType,
    InlinePolicy,
    Resource,
    Statement,
)

_MEMBER_TYPES: dict[str, IdentityType] = {
    "user": IdentityType.USER,
    "group": IdentityType.GROUP,
    "serviceaccount": IdentityType.SERVICE,
    "domain": IdentityType.FEDERATED,
}
_PUBLIC_MEMBERS = {"allusers", "allauthenticatedusers"}


def _member_identity(member: str, project_id: str) -> Identity:
    prefix, _, name = member.partition(":")
    key = prefix.lower()
    if key in _PUBLIC_MEMBERS or member.lower() in _PUBLIC_MEMBERS:
        return Identity(
            identity_id=member,
            name=member,
            type=IdentityType.FEDERATED,
            account=project_id,
            externally_assumable=True,
        )
    return Identity(
        identity_id=member,
        name=name or member,
        type=_MEMBER_TYPES.get(key, IdentityType.FEDERATED),
        account=project_id,
    )


def ingest_gcp_iam(policy: dict[str, Any]) -> Environment:
    """Convert a GCP IAM policy export dict into an :class:`Environment`."""

    project_id = str(policy.get("project_id", "unknown"))
    env_id = f"gcp-{project_id}"
    project_arn = f"//cloudresourcemanager.googleapis.com/projects/{project_id}"

    identities: dict[str, Identity] = {}
    statements_by_member: dict[str, list[Statement]] = {}

    for index, binding in enumerate(policy.get("bindings", [])):
        role = str(binding.get("role", "roles/unknown"))
        for member in binding.get("members", []):
            member = str(member)
            if member not in identities:
                identities[member] = _member_identity(member, project_id)
            statements_by_member.setdefault(member, []).append(
                Statement(
                    sid=f"{role.replace('/', '-')}-{index}",
                    effect=Effect.ALLOW,
                    actions=[role],
                    resources=[project_arn],
                )
            )

    for member, statements in statements_by_member.items():
        identity = identities[member]
        identities[member] = identity.model_copy(
            update={
                "inline_policies": [InlinePolicy(name="gcp-iam", statements=statements)]
            }
        )

    project_resource = Resource(
        arn=project_arn,
        name=project_id,
        service="cloudresourcemanager",
        resource_type="gcp-project",
        account=project_id,
    )

    return Environment(
        environment_id=env_id,
        name=f"GCP project {project_id}",
        accounts=[Account(account_id=project_id, name="gcp")],
        identities=list(identities.values()),
        resources=[project_resource],
    )
