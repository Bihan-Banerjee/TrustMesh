"""The IaC builder shared by the Terraform and CloudFormation readers.

A reader does not build an :class:`Environment` directly. It records what the code
creates (roles, users, groups, policies, resource policies, SCPs) and the
operations that connect them (attach this policy to that role, put this user in
that group). Operations name their target by IAM identity id, so a plan that
attaches a new policy to an *existing* role works once the plan is merged over a
live snapshot (``--baseline``). Without one, an operation on something the code
does not create is reported, never guessed.

Every entity remembers where it was declared (file and line), so a finding can
point at the line that grants it.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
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
)

PLACEHOLDER_ACCOUNT = "000000000000"

# AWS managed policies whose effect is simple enough to model exactly. Any other
# AWS managed policy is attached by ARN and reported as not analyzed.
_ADMIN = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}
AWS_MANAGED: dict[str, dict[str, Any]] = {
    "AdministratorAccess": _ADMIN,
    "IAMFullAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iam:*", "organizations:DescribeAccount"],
                "Resource": "*",
            }
        ],
    },
    "PowerUserAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "NotAction": ["iam:*", "organizations:*", "account:*"],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": [
                    "iam:CreateServiceLinkedRole",
                    "iam:DeleteServiceLinkedRole",
                    "iam:ListRoles",
                    "organizations:DescribeOrganization",
                    "account:ListRegions",
                    "account:GetAccountInformation",
                ],
                "Resource": "*",
            },
        ],
    },
}

Location = tuple[str, int]


class IacError(ValueError):
    """The input is not a Terraform plan or CloudFormation template we can read."""


@dataclass
class ScpAttachment:
    policy_id: str
    target_id: str
    source: str


@dataclass
class IacModel:
    """What a plan or template declares, before it becomes an environment."""

    account: str = PLACEHOLDER_ACCOUNT
    partition: str = "aws"
    identities: dict[str, Identity] = field(default_factory=dict)
    policies: dict[str, Policy] = field(default_factory=dict)
    resources: dict[str, Resource] = field(default_factory=dict)
    attachments: list[tuple[str, str, str]] = field(
        default_factory=list
    )  # (identity, policy, source)
    inline: list[tuple[str, InlinePolicy, str]] = field(default_factory=list)
    memberships: list[tuple[str, str, str]] = field(
        default_factory=list
    )  # (user, group, source)
    scps: list[ScpAttachment] = field(default_factory=list)
    locations: dict[str, Location] = field(
        default_factory=dict
    )  # entity or policy id -> line
    unknowns: list[str] = field(default_factory=list)
    # Policies whose document is read from its own JSON file (policy id -> path),
    # so a remediation can patch that file in place.
    policy_files: dict[str, str] = field(default_factory=dict)

    # -- ids ---------------------------------------------------------------------------

    def arn(self, kind: str, name: str, path: str = "/") -> str:
        path = path if path.startswith("/") else f"/{path}"
        path = path if path.endswith("/") else f"{path}/"
        return f"arn:{self.partition}:iam::{self.account}:{kind}{path}{name}"

    def policy_arn(self, name: str, path: str = "/") -> str:
        return self.arn("policy", name, path)

    def note(self, message: str) -> None:
        if message not in self.unknowns:
            self.unknowns.append(message)

    # -- declarations ------------------------------------------------------------------

    def add_identity(
        self,
        kind: IdentityType,
        name: str,
        *,
        path: str = "/",
        trust: dict[str, Any] | None = None,
        tags: dict[str, str] | None = None,
        boundary: str | None = None,
        where: Location | None = None,
    ) -> Identity:
        segment = {
            IdentityType.ROLE: "role",
            IdentityType.USER: "user",
            IdentityType.GROUP: "group",
        }[kind]
        identity_id = self.arn(segment, name, path)
        identity = Identity(
            identity_id=identity_id,
            name=name,
            type=kind,
            account=self.account,
            tags=dict(tags or {}),
            trust_policy=parse_trust_statements(trust, role_id=identity_id)
            if trust
            else [],
            permission_boundary_id=boundary,
        )
        self.identities[identity_id] = identity
        if where:
            self.locations[identity_id] = where
        return identity

    def add_policy(
        self,
        policy_id: str,
        name: str,
        document: dict[str, Any],
        *,
        kind: PolicyKind = PolicyKind.MANAGED,
        attached_to: str | None = None,
        where: Location | None = None,
    ) -> Policy:
        policy = parse_policy_document(
            document, policy_id=policy_id, name=name, kind=kind, attached_to=attached_to
        )
        self.policies[policy_id] = policy
        if where:
            self.locations[policy_id] = where
        return policy

    def attach(
        self,
        identity_id: str,
        policy_arn: str,
        *,
        source: str,
        where: Location | None = None,
    ) -> None:
        self.ensure_aws_managed(policy_arn)
        self.attachments.append((identity_id, policy_arn, source))
        if where:
            self.locations.setdefault(f"{identity_id}|{policy_arn}", where)

    def put_inline(
        self,
        identity_id: str,
        name: str,
        document: dict[str, Any],
        *,
        source: str,
        where: Location | None = None,
    ) -> None:
        parsed = parse_policy_document(
            document,
            policy_id=f"{identity_id}::{name}",
            name=name,
            kind=PolicyKind.INLINE,
        )
        self.inline.append(
            (identity_id, InlinePolicy(name=name, statements=parsed.statements), source)
        )
        if where:
            self.locations[f"{identity_id}::{name}"] = where

    def add_member(self, user_id: str, group_id: str, *, source: str) -> None:
        self.memberships.append((user_id, group_id, source))

    def add_resource(
        self,
        arn: str,
        name: str,
        service: str,
        resource_type: str,
        *,
        policy: dict[str, Any] | None = None,
        tags: dict[str, str] | None = None,
        sensitivity: Sensitivity | None = None,
        where: Location | None = None,
    ) -> Resource:
        existing = self.resources.get(arn)
        tags = {**(existing.tags if existing else {}), **(tags or {})}
        policy_id = existing.resource_policy_id if existing else None
        if policy is not None:
            policy_id = f"{arn}#policy"
            self.add_policy(
                policy_id,
                f"{name} policy",
                policy,
                kind=PolicyKind.RESOURCE,
                attached_to=arn,
                where=where,
            )
        resource = Resource(
            arn=arn,
            name=name,
            service=service,
            resource_type=resource_type,
            account=self.account,
            tags=tags,
            sensitivity=sensitivity or _sensitivity(tags),
            resource_policy_id=policy_id,
        )
        self.resources[arn] = resource
        if where and arn not in self.locations:
            self.locations[arn] = where
        return resource

    def ensure_aws_managed(self, policy_arn: str) -> None:
        """Model the AWS managed policies we know; note the others."""

        if policy_arn in self.policies or ":iam::aws:policy/" not in policy_arn:
            return
        name = policy_arn.rsplit("/", 1)[-1]
        if name in AWS_MANAGED:
            self.add_policy(policy_arn, name, AWS_MANAGED[name])
        else:
            self.note(
                f"AWS managed policy {name} is attached but not modeled; its grants are not analyzed"
            )

    # -- output ------------------------------------------------------------------------

    def environment(
        self, environment_id: str, base: Environment | None = None
    ) -> Environment:
        """The declared configuration, merged over ``base`` when given."""

        identities: dict[str, Identity] = {}
        policies: dict[str, Policy] = {}
        resources: dict[str, Resource] = {}
        accounts: dict[str, Account] = {}
        if base is not None:
            identities = {i.identity_id: copy.deepcopy(i) for i in base.identities}
            policies = {k: copy.deepcopy(v) for k, v in base.policies.items()}
            resources = {r.arn: copy.deepcopy(r) for r in base.resources}
            accounts = {a.account_id: copy.deepcopy(a) for a in base.accounts}

        for identity_id, identity in self.identities.items():
            identities[identity_id] = copy.deepcopy(identity)
        policies.update(copy.deepcopy(self.policies))
        resources.update(copy.deepcopy(self.resources))
        accounts.setdefault(self.account, Account(account_id=self.account, name="iac"))

        for identity_id, policy_arn, source in self.attachments:
            target = identities.get(identity_id)
            if target is None:
                self.note(
                    f"{source}: attaches to {identity_id}, which this code does not create (pass --baseline)"
                )
                continue
            if policy_arn not in policies and ":iam::aws:policy/" not in policy_arn:
                self.note(
                    f"{source}: policy {policy_arn} is not defined here (pass --baseline)"
                )
            if policy_arn not in target.attached_policy_ids:
                target.attached_policy_ids.append(policy_arn)
        for identity_id, inline, source in self.inline:
            target = identities.get(identity_id)
            if target is None:
                self.note(
                    f"{source}: inline policy on {identity_id}, which this code does not create (pass --baseline)"
                )
                continue
            target.inline_policies = [
                p for p in target.inline_policies if p.name != inline.name
            ] + [inline]
        for user_id, group_id, source in self.memberships:
            user = identities.get(user_id)
            if user is None or group_id not in identities:
                self.note(
                    f"{source}: membership of {user_id} in {group_id} names something this code does not create"
                )
                continue
            if group_id not in user.group_ids:
                user.group_ids.append(group_id)

        for attachment in self.scps:
            placed = False
            for account in accounts.values():
                levels = account.effective_scp_levels()
                if attachment.target_id == account.account_id:
                    account.scp_levels = (
                        [*levels[:-1], [*levels[-1], attachment.policy_id]]
                        if levels
                        else [[attachment.policy_id]]
                    )
                    placed = True
                elif attachment.target_id in account.ou_path:
                    depth = account.ou_path.index(attachment.target_id)
                    while len(levels) <= depth:
                        levels.append([])
                    levels[depth] = [*levels[depth], attachment.policy_id]
                    account.scp_levels = levels
                    placed = True
            if not placed:
                self.note(
                    f"{attachment.source}: SCP target {attachment.target_id} is not an account or OU "
                    "this scan knows (pass an aws-org baseline)"
                )

        return Environment(
            environment_id=environment_id,
            name=base.name if base is not None else environment_id,
            accounts=list(accounts.values()),
            organizational_units=list(base.organizational_units)
            if base is not None
            else [],
            identities=list(identities.values()),
            resources=list(resources.values()),
            policies=policies,
            trusts=list(base.trusts) if base is not None else [],
        )

    def location_of(self, path: Any, env: Environment | None = None) -> Location | None:
        """Where the grant behind a finding is declared.

        The first edge's identity-side grant comes first (the statement someone
        wrote that enables the escalation), then the statements the edge records
        (a trust or resource policy), then the source identity, then the target.
        """

        for edge in path.edges[:1]:
            refs = list(edge.granted_by)
            source = env.identity_by_id(edge.src) if env is not None else None
            if source is not None:
                from trustmesh.policy.evaluator import evaluate

                refs[:0] = evaluate(env, source, edge.action, edge.dst).allow_refs  # type: ignore[arg-type]
            for ref in refs:
                where = self.locations.get(ref.policy_id) or self.locations.get(
                    f"{edge.src}|{ref.policy_id}"
                )
                if where is not None:
                    return where
        return self.locations.get(path.source_id) or self.locations.get(path.target_id)


def parse_document(value: Any, what: str, model: IacModel) -> dict[str, Any] | None:
    """A policy document from a JSON string or an already-parsed mapping."""

    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            model.note(f"{what}: policy document is not valid JSON")
            return None
        if isinstance(parsed, dict):
            return parsed
        model.note(f"{what}: policy document is not a JSON object")
        return None
    model.note(
        f"{what}: policy document is not known at plan time; its grants are not analyzed"
    )
    return None


def _sensitivity(tags: dict[str, str]) -> Sensitivity:
    raw = (
        tags.get("sensitivity")
        or tags.get("Sensitivity")
        or tags.get("data-classification")
        or ""
    ).lower()
    try:
        return Sensitivity(raw) if raw else Sensitivity.NONE
    except ValueError:
        return Sensitivity.NONE
