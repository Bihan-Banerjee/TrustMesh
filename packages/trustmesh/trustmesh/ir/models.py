"""Canonical intermediate representation (IR) for TrustMesh.

Every ingestor (synthetic fixtures, generated orgs, live AWS, and later other
clouds) normalizes into this single vendor-neutral schema, and every engine
(policy evaluator, graph builder, reachability, risk, remediation) consumes it.

Design rules:
- Statement identity is preserved end to end. Every statement carries a stable
  ``sid`` and a ``source`` reference, so any graph edge or finding can be traced
  back to the exact statement that permitted it.
- Models are validated with pydantic v2 at the boundary (ingestion, API). The
  hot path uses the frozen ``EvalStatement`` / ``EvalPolicy`` mirrors in
  ``trustmesh.policy.types`` for speed; this module is the source of truth for
  shape and validation.

The schema intentionally models AWS concepts first, but names are kept generic
enough (identity, resource, trust, permission edge) that Azure RBAC and GCP IAM
can map onto the same graph model in the stretch phase.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class IdentityType(StrEnum):
    """The kind of principal a node represents."""

    USER = "user"
    ROLE = "role"
    GROUP = "group"
    FEDERATED = "federated"
    SERVICE = "service"
    ROOT = "root"


class PolicyKind(StrEnum):
    """Where a policy document comes from, which changes how it is evaluated."""

    MANAGED = "managed"
    INLINE = "inline"
    RESOURCE = "resource"
    TRUST = "trust"
    SCP = "scp"
    RCP = "rcp"
    BOUNDARY = "boundary"


class Effect(StrEnum):
    ALLOW = "Allow"
    DENY = "Deny"


class Sensitivity(StrEnum):
    """Tag-based sensitivity of a resource, used by the risk scoring engine."""

    NONE = "none"
    INTERNAL = "internal"
    PROD = "prod"
    PII = "pii"
    FINANCIAL = "financial"
    SECRETS = "secrets"


class StrictModel(BaseModel):
    """Base model that rejects unknown fields so malformed input fails loudly."""

    model_config = ConfigDict(extra="forbid", frozen=False, use_enum_values=False)


class Condition(StrictModel):
    """A single condition operator entry from a statement ``Condition`` block.

    AWS conditions are ``{operator: {key: [values]}}``. We flatten each
    operator/key pair into one ``Condition`` so the evaluator can iterate a list
    and clearly report which entries it can prove, which it treats as unproven,
    and which use an operator TrustMesh does not yet support.
    """

    operator: str = Field(description="e.g. StringEquals, IpAddress, ArnLike, Bool")
    key: str = Field(description="condition key, e.g. aws:SourceIp, aws:PrincipalOrgID")
    values: list[str] = Field(default_factory=list)


class Statement(StrictModel):
    """One statement inside a policy document, with provenance preserved."""

    sid: str = Field(description="stable statement id, synthesized if absent in source")
    effect: Effect
    actions: list[str] = Field(default_factory=list)
    not_actions: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    not_resources: list[str] = Field(default_factory=list)
    principals: list[str] = Field(
        default_factory=list,
        description="principal ARNs for resource-based and trust policies",
    )
    not_principals: list[str] = Field(default_factory=list)
    conditions: list[Condition] = Field(default_factory=list)

    @field_validator("actions", "not_actions", mode="before")
    @classmethod
    def _coerce_action_list(cls, value: Any) -> list[str]:
        return _as_str_list(value)

    @field_validator("resources", "not_resources", mode="before")
    @classmethod
    def _coerce_resource_list(cls, value: Any) -> list[str]:
        return _as_str_list(value)


class Policy(StrictModel):
    """A policy document. ``attached_to`` names what this document governs."""

    policy_id: str
    name: str
    kind: PolicyKind
    version: str = "2012-10-17"
    statements: list[Statement] = Field(default_factory=list)
    attached_to: str | None = Field(
        default=None,
        description="identity id or resource arn this document is attached to",
    )


class InlinePolicy(StrictModel):
    """An inline policy embedded directly on an identity."""

    name: str
    statements: list[Statement] = Field(default_factory=list)


class TrustRelationship(StrictModel):
    """A resolved edge from a trusting principal to an assumable role.

    Derived from a role's trust (assume-role) policy during ingestion so the
    graph builder does not have to re-parse trust documents.
    """

    from_principal: str
    to_role: str
    sid: str
    cross_account: bool = False
    conditions: list[Condition] = Field(default_factory=list)


class Identity(StrictModel):
    """A user, role, group, or federated/service principal."""

    identity_id: str = Field(description="stable id, ARN for AWS principals")
    name: str
    type: IdentityType
    account: str
    tags: dict[str, str] = Field(default_factory=dict)
    attached_policy_ids: list[str] = Field(default_factory=list)
    inline_policies: list[InlinePolicy] = Field(default_factory=list)
    group_ids: list[str] = Field(default_factory=list)
    trust_policy: list[Statement] = Field(
        default_factory=list,
        description="assume-role policy statements (roles only)",
    )
    permission_boundary_id: str | None = None
    externally_assumable: bool = Field(
        default=False,
        description="true if a principal outside this account or the public can assume it",
    )


class Resource(StrictModel):
    """A non-identity resource such as an S3 bucket, KMS key, or Lambda."""

    arn: str
    name: str
    service: str
    resource_type: str
    account: str
    tags: dict[str, str] = Field(default_factory=dict)
    sensitivity: Sensitivity = Sensitivity.NONE
    resource_policy_id: str | None = None
    owner: str | None = None


class OrganizationalUnit(StrictModel):
    """A node of the AWS Organizations tree: the root (``r-...``) or an OU."""

    ou_id: str
    name: str = ""
    parent_id: str | None = Field(default=None, description="None for the root")
    scp_ids: list[str] = Field(default_factory=list)
    rcp_ids: list[str] = Field(default_factory=list)


class Account(StrictModel):
    """An AWS account and the org-level controls that apply to it.

    ``scp_levels`` holds the SCPs at each level of the hierarchy, from the root
    down to the account itself: ``[[root SCPs], [OU SCPs], ..., [account SCPs]]``.
    An action is allowed only if, at every level, some SCP allows it (and no SCP
    anywhere denies it). ``rcp_levels`` is the same for resource control policies,
    which apply to requests made to this account's resources.

    ``scp_ids`` is the 1.x single-level form, still read: when ``scp_levels`` is
    empty it counts as one level (see :meth:`effective_scp_levels`).
    """

    account_id: str
    name: str = ""
    org_id: str | None = Field(
        default=None,
        description="AWS Organizations id (o-xxxx) this account belongs to, if known",
    )
    scp_ids: list[str] = Field(default_factory=list)
    ou_path: list[str] = Field(
        default_factory=list, description="root id, then each OU id down to the account"
    )
    scp_levels: list[list[str]] = Field(default_factory=list)
    rcp_levels: list[list[str]] = Field(default_factory=list)
    is_management: bool = Field(
        default=False,
        description="the organization's management account: SCPs and RCPs do not apply",
    )

    def effective_scp_levels(self) -> list[list[str]]:
        if self.scp_levels:
            return self.scp_levels
        return [self.scp_ids] if self.scp_ids else []


class Environment(StrictModel):
    """A complete snapshot of an environment: the analyzer's top-level input.

    Policies are stored in a lookup so identities and resources reference them by
    id, avoiding duplication of managed policies attached to many principals.
    """

    environment_id: str
    name: str = ""
    captured_at: str | None = Field(
        default=None, description="ISO-8601 capture time, used for temporal snapshots"
    )
    accounts: list[Account] = Field(default_factory=list)
    organizational_units: list[OrganizationalUnit] = Field(default_factory=list)
    identities: list[Identity] = Field(default_factory=list)
    resources: list[Resource] = Field(default_factory=list)
    policies: dict[str, Policy] = Field(
        default_factory=dict, description="policy_id -> Policy"
    )
    trusts: list[TrustRelationship] = Field(default_factory=list)

    def identity_by_id(self, identity_id: str) -> Identity | None:
        for identity in self.identities:
            if identity.identity_id == identity_id:
                return identity
        return None

    def resource_by_arn(self, arn: str) -> Resource | None:
        for resource in self.resources:
            if resource.arn == arn:
                return resource
        return None

    def account_by_id(self, account_id: str) -> Account | None:
        for account in self.accounts:
            if account.account_id == account_id:
                return account
        return None

    def org_of(self, account_id: str) -> str | None:
        """The org id of an account, if the environment records one."""

        account = self.account_by_id(account_id)
        return account.org_id if account is not None else None


def _as_str_list(value: Any) -> list[str]:
    """Coerce a scalar-or-list JSON field into a list of strings.

    AWS policy documents allow ``"Action": "s3:GetObject"`` or a list. This keeps
    the IR uniform so every downstream consumer sees a list.
    """

    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return [str(value)]
