"""Read-only ingestion of a whole AWS Organization.

From credentials in the management account (or a delegated administrator) this
reads the organization tree, every service control policy (SCP) and resource
control policy (RCP) with what it is attached to, and then, for each member
account, assumes a read-only role and ingests the account with the same code as
``trustmesh ingest aws``. Everything merges into one :class:`Environment`, with
each account's SCPs and RCPs recorded per level of the hierarchy so the evaluator
applies them the way AWS does.

Like the single-account ingest it only reads. A failure in one account (the role
is missing, access is denied) is recorded and the rest carry on.
"""

from __future__ import annotations

import fnmatch
import json
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from trustmesh.ingest.aws import parse_policy_document
from trustmesh.ingest.live_aws import _require_boto3, ingest_live_aws
from trustmesh.ir.models import (
    Account,
    Environment,
    Identity,
    OrganizationalUnit,
    Policy,
    PolicyKind,
    Resource,
    TrustRelationship,
)

DEFAULT_ROLE = "TrustMeshReadOnly"
SESSION_NAME = "trustmesh-scan"
_KINDS = (
    ("SERVICE_CONTROL_POLICY", PolicyKind.SCP),
    ("RESOURCE_CONTROL_POLICY", PolicyKind.RCP),
)


@dataclass(frozen=True)
class OrgAccount:
    account_id: str
    name: str
    path: tuple[str, ...]  # root id, then OU ids, down to the account's parent


@dataclass
class OrgIngestResult:
    """The merged environment plus what happened in each account."""

    environment: Environment
    scanned: list[str] = field(default_factory=list)
    failures: dict[str, str] = field(default_factory=dict)
    filtered: list[str] = field(default_factory=list)

    @property
    def partial(self) -> bool:
        return bool(self.failures)


class _Configured:
    """A boto3 session whose clients all share one botocore config (retries)."""

    def __init__(self, session: Any, config: Any) -> None:
        self._session = session
        self._config = config

    def client(self, name: str, **kwargs: Any) -> Any:
        kwargs.setdefault("config", self._config)
        return self._session.client(name, **kwargs)


def _retry_config() -> Any:
    try:
        from botocore.config import Config
    except ImportError:  # pragma: no cover - botocore ships with boto3
        return None
    return Config(retries={"mode": "adaptive", "max_attempts": 10})


def _pages(client: Any, operation: str, key: str, **kwargs: Any) -> Iterable[Any]:
    for page in client.get_paginator(operation).paginate(**kwargs):
        yield from page.get(key, [])


# -- the organization ---------------------------------------------------------------


def read_tree(org: Any) -> tuple[list[OrganizationalUnit], list[OrgAccount]]:
    """Every root and OU, and every account with the path to it."""

    units: list[OrganizationalUnit] = []
    accounts: list[OrgAccount] = []

    def walk(parent: str, path: tuple[str, ...]) -> None:
        for account in _pages(
            org, "list_accounts_for_parent", "Accounts", ParentId=parent
        ):
            if account.get("Status", "ACTIVE") != "ACTIVE":
                continue
            accounts.append(OrgAccount(account["Id"], account.get("Name", ""), path))
        for unit in _pages(
            org,
            "list_organizational_units_for_parent",
            "OrganizationalUnits",
            ParentId=parent,
        ):
            units.append(
                OrganizationalUnit(
                    ou_id=unit["Id"], name=unit.get("Name", ""), parent_id=parent
                )
            )
            walk(unit["Id"], (*path, unit["Id"]))

    for root in _pages(org, "list_roots", "Roots"):
        units.append(OrganizationalUnit(ou_id=root["Id"], name=root.get("Name", "Root")))
        walk(root["Id"], (root["Id"],))
    return units, accounts


def read_control_policies(
    org: Any,
) -> tuple[dict[str, Policy], dict[str, dict[PolicyKind, list[str]]]]:
    """SCPs and RCPs by ARN, and for each target id the policies attached to it.

    An organization without RCPs enabled answers the RCP listing with an error;
    that simply means there are none.
    """

    policies: dict[str, Policy] = {}
    targets: dict[str, dict[PolicyKind, list[str]]] = {}
    for filter_name, kind in _KINDS:
        try:
            summaries = list(_pages(org, "list_policies", "Policies", Filter=filter_name))
        except Exception:
            if kind is PolicyKind.SCP:
                raise
            continue
        for summary in summaries:
            arn = summary["Arn"]
            content = org.describe_policy(PolicyId=summary["Id"])["Policy"]["Content"]
            document = json.loads(content) if isinstance(content, str) else content
            policies[arn] = parse_policy_document(
                document,
                policy_id=arn,
                name=summary.get("Name", summary["Id"]),
                kind=kind,
            )
            for target in _pages(
                org, "list_targets_for_policy", "Targets", PolicyId=summary["Id"]
            ):
                targets.setdefault(target["TargetId"], {}).setdefault(kind, []).append(
                    arn
                )
    for per_kind in targets.values():
        for ids in per_kind.values():
            ids.sort()
    return policies, targets


def _levels(
    account: OrgAccount, targets: dict[str, dict[PolicyKind, list[str]]], kind: PolicyKind
) -> list[list[str]]:
    return [
        list(targets.get(node, {}).get(kind, []))
        for node in (*account.path, account.account_id)
    ]


def _selected(
    account: OrgAccount,
    units: dict[str, OrganizationalUnit],
    include: Sequence[str],
    exclude: Sequence[str],
) -> bool:
    names = {account.account_id, account.name}
    for node in account.path:
        names.add(node)
        if node in units and units[node].name:
            names.add(units[node].name)

    def hit(patterns: Sequence[str]) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in patterns for name in names)

    if exclude and hit(exclude):
        return False
    return not include or hit(include)


# -- member accounts ----------------------------------------------------------------


def _partition(caller_arn: str) -> str:
    parts = caller_arn.split(":")
    return parts[1] if len(parts) > 1 and parts[1] else "aws"


def assume_session(
    boto3: Any,
    sts: Any,
    *,
    account_id: str,
    role_name: str,
    partition: str,
    external_id: str | None,
    region: str | None,
) -> Any:
    kwargs: dict[str, Any] = {
        "RoleArn": f"arn:{partition}:iam::{account_id}:role/{role_name}",
        "RoleSessionName": SESSION_NAME,
        "DurationSeconds": 3600,
    }
    if external_id:
        kwargs["ExternalId"] = external_id
    creds = sts.assume_role(**kwargs)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )


def ingest_aws_org(
    *,
    session: Any = None,
    profile: str | None = None,
    region: str | None = None,
    role_name: str = DEFAULT_ROLE,
    external_id: str | None = None,
    include: Sequence[str] = (),
    exclude: Sequence[str] = (),
    max_workers: int = 8,
    include_resources: bool = False,
    environment_id: str | None = None,
    on_account: Callable[[str, str | None], None] | None = None,
) -> OrgIngestResult:
    """Read an AWS Organization and every selected member account.

    ``include`` and ``exclude`` are glob patterns matched against the account id,
    the account name, and the ids and names of the root and OUs above it; an
    exclude always wins. ``on_account(account_id, error)`` is called as each
    account finishes, for progress output.
    """

    boto3 = _require_boto3()
    if session is None:
        session = boto3.Session(profile_name=profile, region_name=region)
    config = _retry_config()
    base = _Configured(session, config)
    org = base.client("organizations")
    sts = base.client("sts")

    organization = org.describe_organization()["Organization"]
    org_id = organization["Id"]
    management = organization.get("MasterAccountId", "")
    caller = sts.get_caller_identity()
    partition = _partition(caller.get("Arn", ""))

    units, members = read_tree(org)
    unit_by_id = {u.ou_id: u for u in units}
    policies, targets = read_control_policies(org)
    for unit in units:
        attached = targets.get(unit.ou_id, {})
        unit.scp_ids = list(attached.get(PolicyKind.SCP, []))
        unit.rcp_ids = list(attached.get(PolicyKind.RCP, []))

    chosen = [m for m in members if _selected(m, unit_by_id, include, exclude)]
    result_filtered = sorted(m.account_id for m in members if m not in chosen)

    def scan(member: OrgAccount) -> Environment:
        if member.account_id == caller["Account"]:
            target_session: Any = base
        else:
            target_session = _Configured(
                assume_session(
                    boto3,
                    sts,
                    account_id=member.account_id,
                    role_name=role_name,
                    partition=partition,
                    external_id=external_id,
                    region=region,
                ),
                config,
            )
        return ingest_live_aws(
            session=target_session, include_resources=include_resources
        )

    identities: list[Identity] = []
    resources: list[Resource] = []
    trusts: list[TrustRelationship] = []
    merged: dict[str, Policy] = dict(policies)
    scanned: list[str] = []
    failures: dict[str, str] = {}

    workers = max(1, min(max_workers, len(chosen) or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [(m, pool.submit(scan, m)) for m in chosen]
        for member, future in futures:
            try:
                env = future.result()
            except Exception as exc:  # isolate each account
                failures[member.account_id] = _describe_error(exc)
                if on_account is not None:
                    on_account(member.account_id, failures[member.account_id])
                continue
            scanned.append(member.account_id)
            identities.extend(env.identities)
            resources.extend(env.resources)
            trusts.extend(env.trusts)
            for policy_id, policy in env.policies.items():
                merged.setdefault(policy_id, policy)
            if on_account is not None:
                on_account(member.account_id, None)

    accounts = [
        Account(
            account_id=m.account_id,
            name=m.name,
            org_id=org_id,
            ou_path=list(m.path),
            scp_levels=_levels(m, targets, PolicyKind.SCP),
            rcp_levels=_levels(m, targets, PolicyKind.RCP),
            is_management=m.account_id == management,
        )
        for m in chosen
    ]
    environment = Environment(
        environment_id=environment_id or f"aws-org-{org_id}",
        name=f"AWS Organization {org_id}",
        accounts=accounts,
        organizational_units=units,
        identities=identities,
        resources=resources,
        policies=merged,
        trusts=trusts,
    )
    return OrgIngestResult(
        environment=environment,
        scanned=sorted(scanned),
        failures=dict(sorted(failures.items())),
        filtered=result_filtered,
    )


def _describe_error(exc: Exception) -> str:
    """A short reason for a failed account. Never includes credentials."""

    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        error = response.get("Error", {})
        code = error.get("Code", "")
        message = error.get("Message", "")
        if code:
            return f"{code}: {message}".rstrip(": ")
    return f"{type(exc).__name__}: {exc}"
