"""Read a Terraform plan (``terraform show -json plan.out``) into an IaC model.

The plan's ``planned_values`` hold what each resource will look like after apply.
Values Terraform cannot know until apply (the ARN of a role it is creating, a
policy rendered from such an ARN) are missing there; for those the reader follows
the plan's ``configuration`` references to the resource they come from, which
this scan models itself. What still cannot be resolved is reported, not guessed.

Covered resources: IAM roles, users, groups and their inline and managed policy
attachments, group membership, ``aws_iam_policy_document`` data sources, S3
buckets and bucket policies, KMS key policies, and Organizations SCPs/RCPs with
their attachments.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from trustmesh.iac.model import (
    IacError,
    IacModel,
    Location,
    ScpAttachment,
    parse_document,
)
from trustmesh.ir.models import IdentityType, PolicyKind, Sensitivity

_INDEX = re.compile(r"\[[^\]]*\]")
_KIND = {
    "aws_iam_role": IdentityType.ROLE,
    "aws_iam_user": IdentityType.USER,
    "aws_iam_group": IdentityType.GROUP,
}


@dataclass
class _Res:
    address: str
    module: str  # "" or "module.a.module.b" (indices stripped)
    type: str
    name: str
    mode: str
    values: dict[str, Any]
    unknown: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        prefix = "data." if self.mode == "data" else ""
        own = f"{prefix}{self.type}.{self.name}"
        return f"{self.module}.{own}" if self.module else own


def _strip(address: str) -> str:
    return _INDEX.sub("", address)


def _walk(module: dict[str, Any] | None) -> Iterator[dict[str, Any]]:
    if not module:
        return
    yield from module.get("resources") or []
    for child in module.get("child_modules") or []:
        yield from _walk(child)


class TerraformPlan:
    def __init__(
        self, plan: dict[str, Any], *, source_dir: Path | None, account: str | None
    ) -> None:
        if not isinstance(plan, dict) or "planned_values" not in plan:
            raise IacError(
                "not a Terraform plan: expected the output of `terraform show -json plan.out`"
            )
        self.plan = plan
        self.resources: dict[str, _Res] = {}
        self.by_key: dict[str, list[_Res]] = {}
        unknown = {
            change["address"]: (change.get("change") or {}).get("after_unknown") or {}
            for change in plan.get("resource_changes") or []
            if "address" in change
        }
        prior = ((plan.get("prior_state") or {}).get("values") or {}).get("root_module")
        for raw in [
            *_walk(prior),
            *_walk((plan.get("planned_values") or {}).get("root_module")),
        ]:
            address = raw["address"]
            parts = _strip(address).split(".")
            module = ".".join(
                parts[: len(parts) - (3 if raw.get("mode") == "data" else 2)]
            )
            res = _Res(
                address=address,
                module=module,
                type=raw["type"],
                name=raw["name"],
                mode=raw.get("mode", "managed"),
                values=raw.get("values") or {},
                unknown=unknown.get(address, {}),
            )
            self.resources[address] = res  # planned values win over prior state
        for res in self.resources.values():
            self.by_key.setdefault(res.key, []).append(res)
        self.outputs: dict[str, list[str]] = {}
        self.config = self._index_config(
            (plan.get("configuration") or {}).get("root_module") or {}, ""
        )
        self.model = IacModel(account=account or self._account() or IacModel.account)
        self.region = self._region()
        self.locator = _Locator(
            source_dir, (plan.get("configuration") or {}).get("root_module") or {}
        )

    # -- configuration -------------------------------------------------------------------

    def _index_config(
        self, module: dict[str, Any], prefix: str
    ) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for resource in module.get("resources") or []:
            key = f"{prefix}.{resource['address']}" if prefix else resource["address"]
            out[key] = resource.get("expressions") or {}
        for name, call in (module.get("module_calls") or {}).items():
            child = f"{prefix}.module.{name}" if prefix else f"module.{name}"
            module_body = call.get("module") or {}
            for out_name, output in (module_body.get("outputs") or {}).items():
                refs = ((output or {}).get("expression") or {}).get("references") or []
                self.outputs[f"{child}.{out_name}"] = [f"{child}.{r}" for r in refs]
            out.update(self._index_config(module_body, child))
        return out

    def _account(self) -> str | None:
        for res in self.resources.values():
            if res.type == "aws_caller_identity" and res.values.get("account_id"):
                return str(res.values["account_id"])
        return None

    def _region(self) -> str:
        providers = (self.plan.get("configuration") or {}).get("provider_config") or {}
        region = ((providers.get("aws") or {}).get("expressions") or {}).get(
            "region"
        ) or {}
        return str(region.get("constant_value") or "us-east-1")

    # -- values ---------------------------------------------------------------------------

    def _refs(self, res: _Res, path: Iterable[Any]) -> list[str]:
        node: Any = self.config.get(res.key, {})
        for step in path:
            if isinstance(node, list):
                node = node[step] if isinstance(step, int) and step < len(node) else {}
            elif isinstance(node, dict):
                node = node.get(step, {})
        refs = node.get("references", []) if isinstance(node, dict) else []
        return [f"{res.module}.{r}" if res.module else r for r in refs]

    def _target(self, ref: str) -> tuple[_Res, str] | None:
        """``[module.x.]type.name.attr`` (or ``data.type.name.attr``) to a resource."""

        ref = _strip(ref)
        parts = ref.split(".")
        i = 0
        while i + 1 < len(parts) and parts[i] == "module":
            i += 2
        own = parts[i:]
        width = 3 if own and own[0] == "data" else 2
        if len(own) <= width:
            return None
        key = ".".join(parts[: i + width])
        found = self.by_key.get(key)
        return (found[0], own[width]) if found else None

    def resolved(self, res: _Res, attr: str, path: Iterable[Any] = ()) -> list[Any]:
        """Values for ``attr``: the planned value, else the referenced resources'."""

        steps = [attr, *path]
        pending = list(self._refs(res, steps))
        seen: set[str] = set()
        while pending:
            ref = _strip(pending.pop(0))
            if ref in seen:
                continue
            seen.add(ref)
            if ref in self.outputs:  # a module output: follow what it references
                pending[:0] = self.outputs[ref]
                continue
            hit = self._target(ref)
            if hit is None:
                continue
            target, target_attr = hit
            value = self.attr(target, target_attr)
            if value is not None:
                return value if isinstance(value, list) else [value]
        return []

    def value(self, res: _Res, attr: str) -> Any:
        if res.values.get(attr) is not None:
            return res.values[attr]
        values = self.resolved(res, attr)
        return values[0] if values else None

    def attr(self, res: _Res, attr: str) -> Any:
        """An attribute of a resource, computing ids Terraform only knows after apply."""

        if res.values.get(attr) is not None:
            return res.values[attr]
        model = self.model
        if res.type in _KIND and attr in {"arn", "unique_id"}:
            name = self.name_of(res)
            segment = {
                "aws_iam_role": "role",
                "aws_iam_user": "user",
                "aws_iam_group": "group",
            }[res.type]
            return model.arn(segment, name, res.values.get("path") or "/")
        if res.type in _KIND and attr in {"name", "id"}:
            return self.name_of(res)
        if res.type == "aws_iam_policy" and attr in {"arn", "id", "policy_arn"}:
            return model.policy_arn(self.name_of(res), res.values.get("path") or "/")
        if res.type == "aws_s3_bucket" and attr in {"arn"}:
            return f"arn:{model.partition}:s3:::{self.name_of(res)}"
        if res.type == "aws_s3_bucket" and attr in {"id", "bucket"}:
            return self.name_of(res)
        if res.type == "aws_kms_key" and attr in {"arn", "id", "key_id"}:
            return self._kms_arn(res)
        if res.type == "aws_organizations_policy" and attr in {"id", "arn"}:
            return self._org_policy_id(res)
        if res.type == "aws_iam_policy_document" and attr == "json":
            document = self.document_from_blocks(res)
            return json.dumps(document) if document is not None else None
        if res.type == "aws_caller_identity" and attr == "account_id":
            return model.account
        return self.value(res, attr) if attr in self.config.get(res.key, {}) else None

    def name_of(self, res: _Res) -> str:
        key = "bucket" if res.type == "aws_s3_bucket" else "name"
        known = res.values.get(key)
        if known:
            return str(known)
        prefix = res.values.get(f"{key}_prefix")
        self.model.note(
            f"{res.address}: {key} is generated at apply time; using a placeholder"
        )
        return f"{prefix or res.name}-generated"

    def _kms_arn(self, res: _Res) -> str:
        return f"arn:{self.model.partition}:kms:{self.region}:{self.model.account}:key/{_strip(res.address)}"

    def _org_policy_id(self, res: _Res) -> str:
        return f"arn:{self.model.partition}:organizations::{self.model.account}:policy/{self.name_of(res)}"

    # -- documents ------------------------------------------------------------------------

    def document(self, res: _Res, attr: str) -> dict[str, Any] | None:
        """A policy document attribute. When it is unknown at plan time, only a
        reference to a rendered document (``aws_iam_policy_document.*.json``) can
        stand in for it: other references (an ARN inside ``jsonencode``) cannot."""

        raw = res.values.get(attr)
        if raw is None:
            for ref in self._refs(res, [attr]):
                hit = self._target(ref)
                if (
                    hit is not None
                    and hit[0].type == "aws_iam_policy_document"
                    and hit[1] == "json"
                ):
                    raw = self.attr(hit[0], "json")
                    break
        return parse_document(raw, f"{res.address}.{attr}", self.model)

    def document_from_blocks(self, res: _Res) -> dict[str, Any] | None:
        """Rebuild an ``aws_iam_policy_document`` whose JSON is unknown at plan time."""

        statements = res.values.get("statement")
        if not isinstance(statements, list) or not statements:
            return None
        out: list[dict[str, Any]] = []
        for i, block in enumerate(statements):
            stmt: dict[str, Any] = {"Effect": block.get("effect") or "Allow"}
            if block.get("sid"):
                stmt["Sid"] = block["sid"]
            for tf_key, aws_key in (
                ("actions", "Action"),
                ("not_actions", "NotAction"),
                ("resources", "Resource"),
                ("not_resources", "NotResource"),
            ):
                values = block.get(tf_key) or self.resolved(res, "statement", (i, tf_key))
                if values:
                    stmt[aws_key] = sorted(values)
            for tf_key, aws_key in (
                ("principals", "Principal"),
                ("not_principals", "NotPrincipal"),
            ):
                blocks = block.get(tf_key) or []
                principal: dict[str, list[str]] = {}
                for j, p in enumerate(blocks):
                    ids = p.get("identifiers") or self.resolved(
                        res, "statement", (i, tf_key, j, "identifiers")
                    )
                    principal.setdefault(p.get("type") or "AWS", []).extend(ids)
                if principal:
                    stmt[aws_key] = principal
            conditions: dict[str, dict[str, list[str]]] = {}
            for cond in block.get("condition") or []:
                conditions.setdefault(cond["test"], {})[cond["variable"]] = list(
                    cond.get("values") or []
                )
            if conditions:
                stmt["Condition"] = conditions
            if not any(k in stmt for k in ("Action", "NotAction")):
                self.model.note(f"{res.address}: statement {i} has no known actions")
                continue
            out.append(stmt)
        return {"Version": "2012-10-17", "Statement": out}

    # -- building -------------------------------------------------------------------------

    def identity_id(self, kind: str, ref: Any) -> str | None:
        """An identity id from a name or ARN, preferring identities this plan creates."""

        if not ref:
            return None
        text = str(ref)
        if text.startswith("arn:"):
            return text
        segment = {
            "role": IdentityType.ROLE,
            "user": IdentityType.USER,
            "group": IdentityType.GROUP,
        }[kind]
        for identity in self.model.identities.values():
            if identity.type is segment and identity.name == text:
                return identity.identity_id
        return self.model.arn(kind, text)

    def _file(self, res: _Res, attr: str, policy_id: str) -> None:
        path = self.locator.policy_file(res, attr)
        if path is not None:
            self.model.policy_files[policy_id] = path

    def build(self) -> IacModel:
        model = self.model
        managed = [r for r in self.resources.values() if r.mode == "managed"]
        for res in managed:
            where = self.locator.find(res)
            if res.type in _KIND:
                trust = (
                    self.document(res, "assume_role_policy")
                    if res.type == "aws_iam_role"
                    else None
                )
                identity = model.add_identity(
                    _KIND[res.type],
                    self.name_of(res),
                    path=res.values.get("path") or "/",
                    trust=trust,
                    tags=res.values.get("tags") or {},
                    boundary=self.value(res, "permissions_boundary"),
                    where=where,
                )
                if identity.permission_boundary_id:
                    model.ensure_aws_managed(identity.permission_boundary_id)
                if res.type == "aws_iam_role":
                    self._file(
                        res, "assume_role_policy", f"{identity.identity_id}::trust"
                    )
            elif res.type == "aws_iam_policy":
                document = self.document(res, "policy")
                if document is not None:
                    policy_id = str(self.attr(res, "arn"))
                    model.add_policy(policy_id, self.name_of(res), document, where=where)
                    self._file(res, "policy", policy_id)
            elif res.type == "aws_organizations_policy":
                document = self.document(res, "content")
                policy_kind = (
                    PolicyKind.RCP
                    if res.values.get("type") == "RESOURCE_CONTROL_POLICY"
                    else PolicyKind.SCP
                )
                if res.values.get("type") not in (
                    None,
                    "SERVICE_CONTROL_POLICY",
                    "RESOURCE_CONTROL_POLICY",
                ):
                    continue
                if document is not None:
                    model.add_policy(
                        self._org_policy_id(res),
                        self.name_of(res),
                        document,
                        kind=policy_kind,
                        where=where,
                    )
                    self._file(res, "content", self._org_policy_id(res))
            elif res.type == "aws_s3_bucket":
                name = self.name_of(res)
                model.add_resource(
                    f"arn:{model.partition}:s3:::{name}",
                    name,
                    "s3",
                    "bucket",
                    tags=res.values.get("tags") or {},
                    where=where,
                )
            elif res.type == "aws_kms_key":
                document = (
                    self.document(res, "policy")
                    if self.value(res, "policy") is not None
                    else None
                )
                model.add_resource(
                    self._kms_arn(res),
                    _strip(res.address),
                    "kms",
                    "key",
                    policy=document,
                    tags=res.values.get("tags") or {},
                    sensitivity=Sensitivity.SECRETS,
                    where=where,
                )

        for res in managed:
            where = self.locator.find(res)
            source = res.address
            if res.type == "aws_iam_role":
                role = self.identity_id("role", self.name_of(res)) or ""
                for arn in res.values.get("managed_policy_arns") or self.resolved(
                    res, "managed_policy_arns"
                ):
                    model.attach(role, str(arn), source=source, where=where)
                for block in res.values.get("inline_policy") or []:
                    document = parse_document(
                        block.get("policy"), f"{source}.inline_policy", model
                    )
                    if document is not None and block.get("name"):
                        model.put_inline(
                            role, block["name"], document, source=source, where=where
                        )
            elif res.type in {
                "aws_iam_role_policy",
                "aws_iam_user_policy",
                "aws_iam_group_policy",
            }:
                kind = res.type.split("_")[2]
                target = self.identity_id(kind, self.value(res, kind))
                document = self.document(res, "policy")
                if target and document is not None:
                    model.put_inline(
                        target, self.name_of(res), document, source=source, where=where
                    )
                    self._file(res, "policy", f"{target}::{self.name_of(res)}")
            elif res.type in {
                "aws_iam_role_policy_attachment",
                "aws_iam_user_policy_attachment",
                "aws_iam_group_policy_attachment",
            }:
                kind = res.type.split("_")[2]
                target = self.identity_id(kind, self.value(res, kind))
                policy = self.value(res, "policy_arn")
                if target and policy:
                    model.attach(target, str(policy), source=source, where=where)
                else:
                    model.note(f"{source}: target or policy is not known at plan time")
            elif res.type == "aws_iam_policy_attachment":
                policy = self.value(res, "policy_arn")
                if not policy:
                    model.note(f"{source}: policy is not known at plan time")
                    continue
                for kind in ("role", "user", "group"):
                    names = res.values.get(f"{kind}s") or self.resolved(res, f"{kind}s")
                    for target in filter(
                        None, (self.identity_id(kind, n) for n in names)
                    ):
                        model.attach(target, str(policy), source=source, where=where)
            elif res.type == "aws_iam_user_group_membership":
                user = self.identity_id("user", self.value(res, "user"))
                if user is None:
                    model.note(f"{source}: user is not known at plan time")
                    continue
                groups = res.values.get("groups") or self.resolved(res, "groups")
                for group_id in filter(
                    None, (self.identity_id("group", g) for g in groups)
                ):
                    model.add_member(user, group_id, source=source)
            elif res.type == "aws_iam_group_membership":
                members_of = self.identity_id("group", self.value(res, "group"))
                if members_of is None:
                    model.note(f"{source}: group is not known at plan time")
                    continue
                users = res.values.get("users") or self.resolved(res, "users")
                for user_id in filter(None, (self.identity_id("user", u) for u in users)):
                    model.add_member(user_id, members_of, source=source)
            elif res.type == "aws_s3_bucket_policy":
                bucket = self.value(res, "bucket")
                document = self.document(res, "policy")
                if not bucket:
                    model.note(f"{source}: bucket is not known at plan time")
                elif document is not None:
                    name = str(bucket).rsplit(":", 1)[-1]
                    model.add_resource(
                        f"arn:{model.partition}:s3:::{name}",
                        name,
                        "s3",
                        "bucket",
                        policy=document,
                        where=where,
                    )
            elif res.type == "aws_organizations_policy_attachment":
                policy = self.value(res, "policy_id")
                target = self.value(res, "target_id")
                if policy and target:
                    model.scps.append(ScpAttachment(str(policy), str(target), source))
                else:
                    model.note(f"{source}: policy or target is not known at plan time")
        return model


class _Locator:
    """Find ``resource "type" "name"`` in the .tf files, following local modules."""

    _BLOCK = re.compile(r'^[ \t]*resource[ \t]+"([^"]+)"[ \t]+"([^"]+)"', re.MULTILINE)

    _FILE = re.compile(
        r'^[ \t]*(\w+)[ \t]*=[ \t]*file\([ \t]*"(?:\$\{path\.(?:module|root)\}/)?([^"$]+\.json)"[ \t]*\)',
        re.MULTILINE,
    )

    def __init__(self, root: Path | None, config: dict[str, Any]) -> None:
        self.dirs: dict[str, Path] = {}
        self.cache: dict[Path, dict[tuple[str, str], Location]] = {}
        self.files: dict[tuple[Path, str, str], dict[str, str]] = {}
        if root is not None:
            self._modules(root, config, "")

    def _modules(self, directory: Path, module: dict[str, Any], prefix: str) -> None:
        self.dirs[prefix] = directory
        for name, call in (module.get("module_calls") or {}).items():
            source = str(call.get("source") or "")
            if source.startswith(("./", "../")):
                child = f"{prefix}.module.{name}" if prefix else f"module.{name}"
                self._modules(
                    (directory / source).resolve(), call.get("module") or {}, child
                )

    def find(self, res: _Res) -> Location | None:
        directory = self.dirs.get(res.module)
        if directory is None or res.mode != "managed":
            return None
        if directory not in self.cache:
            found: dict[tuple[str, str], Location] = {}
            for tf in sorted(directory.glob("*.tf")):
                text = tf.read_text("utf-8", errors="replace")
                for match in self._BLOCK.finditer(text):
                    line = text.count("\n", 0, match.start()) + 1
                    key = (match.group(1), match.group(2))
                    found.setdefault(key, (_display(tf), line))
                    end = text.find("\n}", match.end())
                    block = text[match.end() : end if end != -1 else len(text)]
                    self.files[(directory, *key)] = {
                        m.group(1): _display(directory / m.group(2))
                        for m in self._FILE.finditer(block)
                    }
            self.cache[directory] = found
        return self.cache[directory].get((res.type, res.name))

    def policy_file(self, res: _Res, attr: str) -> str | None:
        """The JSON file an attribute reads with ``file("...json")``, if any."""

        directory = self.dirs.get(res.module)
        if directory is None or self.find(res) is None:
            return None
        return self.files.get((directory, res.type, res.name), {}).get(attr)


def _display(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def read_terraform_plan(
    plan: Path | dict[str, Any],
    *,
    source_dir: Path | None = None,
    account: str | None = None,
) -> IacModel:
    """Read a plan file (or its parsed JSON) into an :class:`IacModel`."""

    if isinstance(plan, Path):
        try:
            data = json.loads(plan.read_text("utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            raise IacError(f"could not read {plan}: {exc}") from exc
        if source_dir is None:
            source_dir = plan.parent
    else:
        data = plan
    return TerraformPlan(data, source_dir=source_dir, account=account).build()
