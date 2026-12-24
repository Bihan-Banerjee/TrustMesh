"""Read a CloudFormation template (YAML or JSON) into an IaC model.

Intrinsic functions are resolved to stable values where the template decides
them: ``Ref`` and ``Fn::GetAtt`` of a resource in the template become that
resource's name or ARN, ``Fn::Sub`` and ``Fn::Join`` are expanded, and the
pseudo parameters (``AWS::AccountId``, ``AWS::Partition``, ``AWS::Region``) take
the scan's values. Parameters use their ``Default``. Anything else (an import, a
parameter without a default, a condition) becomes an ``unresolved:...``
placeholder and is reported.

Covered resources: ``AWS::IAM::Role``, ``User``, ``Group``, ``ManagedPolicy``,
``Policy``, ``UserToGroupAddition``, ``AWS::S3::Bucket``, ``AWS::S3::BucketPolicy``
and ``AWS::KMS::Key``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from trustmesh.iac.model import IacError, IacModel, Location
from trustmesh.ir.models import IdentityType, Sensitivity

_KIND = {
    "AWS::IAM::Role": (IdentityType.ROLE, "role", "RoleName"),
    "AWS::IAM::User": (IdentityType.USER, "user", "UserName"),
    "AWS::IAM::Group": (IdentityType.GROUP, "group", "GroupName"),
}
_SUB = re.compile(r"\$\{([^}!][^}]*)\}")


class _Loader(yaml.SafeLoader):
    """YAML with the CloudFormation short-form tags (``!Ref``, ``!Sub``...)."""


def _tag(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> dict[str, Any]:
    name = "Ref" if suffix == "Ref" else f"Fn::{suffix}"
    value: Any
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
        if suffix == "GetAtt" and isinstance(value, str):
            value = value.split(".", 1)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)  # type: ignore[arg-type]
    return {name: value}


_Loader.add_multi_constructor("!", _tag)
# CloudFormation dates such as Version: 2012-10-17 must stay strings.
_Loader.yaml_implicit_resolvers = {
    key: [
        (tag, regexp) for tag, regexp in resolvers if tag != "tag:yaml.org,2002:timestamp"
    ]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


class CloudFormationTemplate:
    def __init__(
        self,
        template: dict[str, Any],
        *,
        lines: dict[str, Location],
        account: str | None,
        region: str,
    ) -> None:
        if not isinstance(template, dict) or not isinstance(
            template.get("Resources"), dict
        ):
            raise IacError("not a CloudFormation template: no Resources section")
        self.template = template
        self.resources: dict[str, dict[str, Any]] = template["Resources"]
        self.parameters: dict[str, Any] = template.get("Parameters") or {}
        self.lines = lines
        self.model = IacModel(account=account or IacModel.account)
        self.region = region

    # -- intrinsics -------------------------------------------------------------------------

    def resolve(self, value: Any, where: str) -> Any:
        if isinstance(value, list):
            return [self.resolve(v, where) for v in value]
        if not isinstance(value, dict):
            return value
        if len(value) == 1:
            ((key, arg),) = value.items()
            if key == "Ref":
                return self.ref(str(arg), where)
            if key == "Fn::GetAtt":
                parts = arg if isinstance(arg, list) else str(arg).split(".", 1)
                return self.get_att(
                    str(parts[0]), str(parts[1]) if len(parts) > 1 else "Arn", where
                )
            if key == "Fn::Sub":
                text, variables = (arg[0], arg[1]) if isinstance(arg, list) else (arg, {})
                return self.sub(str(text), variables or {}, where)
            if key == "Fn::Join":
                sep, items = arg
                parts = self.resolve(items, where)
                return str(sep).join(
                    str(p) for p in (parts if isinstance(parts, list) else [parts])
                )
            if key.startswith("Fn::") or key == "Condition":
                self.model.note(
                    f"{where}: {key} is not evaluated; the value is unresolved"
                )
                return f"unresolved:{key}"
        return {k: self.resolve(v, where) for k, v in value.items()}

    def ref(self, name: str, where: str) -> str:
        pseudo = {
            "AWS::AccountId": self.model.account,
            "AWS::Partition": self.model.partition,
            "AWS::Region": self.region,
            "AWS::URLSuffix": "amazonaws.com",
            "AWS::StackName": "stack",
        }
        if name in pseudo:
            return pseudo[name]
        if name in self.parameters:
            default = (self.parameters[name] or {}).get("Default")
            if default is not None:
                return str(default)
            self.model.note(
                f"{where}: parameter {name} has no default; the value is unresolved"
            )
            return f"unresolved:{name}"
        if name in self.resources:
            return self.physical(name, "Ref")
        self.model.note(f"{where}: Ref {name} names nothing in the template")
        return f"unresolved:{name}"

    def get_att(self, name: str, attribute: str, where: str) -> str:
        if name not in self.resources:
            self.model.note(
                f"{where}: GetAtt {name}.{attribute} names nothing in the template"
            )
            return f"unresolved:{name}.{attribute}"
        return self.physical(name, attribute)

    def sub(self, text: str, variables: dict[str, Any], where: str) -> str:
        def replace(match: re.Match[str]) -> str:
            token = match.group(1)
            if token in variables:
                return str(self.resolve(variables[token], where))
            if "." in token:
                name, attribute = token.split(".", 1)
                return self.get_att(name, attribute, where)
            return self.ref(token, where)

        return _SUB.sub(replace, text)

    def physical(self, logical: str, attribute: str) -> str:
        """The name (``Ref``) or ARN (``Arn``) a resource in the template gets."""

        resource = self.resources[logical]
        kind = resource.get("Type", "")
        props = resource.get("Properties") or {}
        model = self.model
        if kind in _KIND:
            _, segment, name_key = _KIND[kind]
            name = self.name(logical, props.get(name_key))
            if attribute == "Arn":
                return model.arn(
                    segment, name, str(self.resolve(props.get("Path", "/"), logical))
                )
            return name
        if kind == "AWS::IAM::ManagedPolicy":
            name = self.name(logical, props.get("ManagedPolicyName"))
            return model.policy_arn(
                name, str(self.resolve(props.get("Path", "/"), logical))
            )
        if kind == "AWS::S3::Bucket":
            name = self.name(logical, props.get("BucketName"))
            return f"arn:{model.partition}:s3:::{name}" if attribute == "Arn" else name
        if kind == "AWS::KMS::Key":
            arn = f"arn:{model.partition}:kms:{self.region}:{model.account}:key/{logical}"
            return arn if attribute == "Arn" else logical
        return f"{logical}"

    def name(self, logical: str, explicit: Any) -> str:
        if explicit is not None:
            return str(self.resolve(explicit, logical))
        return logical  # CloudFormation generates "<stack>-<logical>-<suffix>"; the id is stable

    # -- building ---------------------------------------------------------------------------

    def document(self, value: Any, where: str) -> dict[str, Any] | None:
        resolved = self.resolve(value, where)
        if isinstance(resolved, str) and resolved.startswith("unresolved:"):
            return None  # already reported
        if isinstance(resolved, str):
            try:
                resolved = json.loads(resolved)
            except json.JSONDecodeError:
                self.model.note(f"{where}: policy document is not valid JSON")
                return None
        if not isinstance(resolved, dict):
            self.model.note(f"{where}: policy document is missing")
            return None
        return resolved

    def principal_id(self, kind: str, value: Any, where: str) -> str:
        """The identity id for a ``Roles``/``Users``/``Groups`` entry.

        A ``Ref`` to an identity in the template uses that identity's ARN, path
        included; a plain name prefers an identity the template creates.
        """

        if isinstance(value, dict) and isinstance(value.get("Ref"), str):
            logical = value["Ref"]
            if self.resources.get(logical, {}).get("Type") in _KIND:
                return self.physical(logical, "Arn")
        resolved = str(self.resolve(value, where))
        if resolved.startswith("arn:"):
            return resolved
        for identity in self.model.identities.values():
            if identity.name == resolved and identity.identity_id.split(":")[
                -1
            ].startswith(kind):
                return identity.identity_id
        return self.model.arn(kind, resolved)

    def build(self) -> IacModel:
        model = self.model
        for logical, resource in self.resources.items():
            kind = resource.get("Type", "")
            props = resource.get("Properties") or {}
            where = self.lines.get(logical)
            if kind in _KIND:
                identity_type, segment, name_key = _KIND[kind]
                trust = None
                if kind == "AWS::IAM::Role":
                    trust = self.document(
                        props.get("AssumeRolePolicyDocument"),
                        f"{logical}.AssumeRolePolicyDocument",
                    )
                tags = {
                    t["Key"]: str(self.resolve(t["Value"], logical))
                    for t in props.get("Tags") or []
                    if "Key" in t
                }
                boundary = props.get("PermissionsBoundary")
                identity = model.add_identity(
                    identity_type,
                    self.name(logical, props.get(name_key)),
                    path=str(self.resolve(props.get("Path", "/"), logical)),
                    trust=trust,
                    tags=tags,
                    boundary=str(self.resolve(boundary, logical))
                    if boundary is not None
                    else None,
                    where=where,
                )
                if identity.permission_boundary_id:
                    model.ensure_aws_managed(identity.permission_boundary_id)
            elif kind == "AWS::IAM::ManagedPolicy":
                document = self.document(
                    props.get("PolicyDocument"), f"{logical}.PolicyDocument"
                )
                if document is not None:
                    name = self.name(logical, props.get("ManagedPolicyName"))
                    model.add_policy(
                        self.physical(logical, "Ref"), name, document, where=where
                    )
            elif kind == "AWS::S3::Bucket":
                name = self.physical(logical, "Ref")
                tags = {
                    t["Key"]: str(self.resolve(t["Value"], logical))
                    for t in props.get("Tags") or []
                    if "Key" in t
                }
                model.add_resource(
                    f"arn:{model.partition}:s3:::{name}",
                    name,
                    "s3",
                    "bucket",
                    tags=tags,
                    where=where,
                )
            elif kind == "AWS::KMS::Key":
                document = (
                    self.document(props["KeyPolicy"], f"{logical}.KeyPolicy")
                    if "KeyPolicy" in props
                    else None
                )
                model.add_resource(
                    self.physical(logical, "Arn"),
                    logical,
                    "kms",
                    "key",
                    policy=document,
                    sensitivity=Sensitivity.SECRETS,
                    where=where,
                )

        for logical, resource in self.resources.items():
            kind = resource.get("Type", "")
            props = resource.get("Properties") or {}
            where = self.lines.get(logical)
            if kind in _KIND:
                _, segment, _ = _KIND[kind]
                own = self.physical(logical, "Arn")
                for arn in self.resolve(props.get("ManagedPolicyArns") or [], logical):
                    model.attach(own, str(arn), source=logical, where=where)
                for block in props.get("Policies") or []:
                    document = self.document(
                        block.get("PolicyDocument"), f"{logical}.Policies"
                    )
                    name = str(self.resolve(block.get("PolicyName", "inline"), logical))
                    if document is not None:
                        model.put_inline(own, name, document, source=logical, where=where)
                if kind == "AWS::IAM::User":
                    for group in props.get("Groups") or []:
                        model.add_member(
                            own,
                            self.principal_id("group", group, logical),
                            source=logical,
                        )
            elif kind == "AWS::IAM::ManagedPolicy":
                arn = self.physical(logical, "Ref")
                for key, segment in (
                    ("Roles", "role"),
                    ("Users", "user"),
                    ("Groups", "group"),
                ):
                    for target in props.get(key) or []:
                        model.attach(
                            self.principal_id(segment, target, logical),
                            arn,
                            source=logical,
                            where=where,
                        )
            elif kind == "AWS::IAM::Policy":
                document = self.document(
                    props.get("PolicyDocument"), f"{logical}.PolicyDocument"
                )
                name = str(self.resolve(props.get("PolicyName", logical), logical))
                if document is None:
                    continue
                for key, segment in (
                    ("Roles", "role"),
                    ("Users", "user"),
                    ("Groups", "group"),
                ):
                    for target in props.get(key) or []:
                        model.put_inline(
                            self.principal_id(segment, target, logical),
                            name,
                            document,
                            source=logical,
                            where=where,
                        )
            elif kind == "AWS::IAM::UserToGroupAddition":
                group = self.principal_id("group", props.get("GroupName"), logical)
                for user in props.get("Users") or []:
                    model.add_member(
                        self.principal_id("user", user, logical), group, source=logical
                    )
            elif kind == "AWS::S3::BucketPolicy":
                bucket = str(self.resolve(props.get("Bucket"), logical))
                document = self.document(
                    props.get("PolicyDocument"), f"{logical}.PolicyDocument"
                )
                if document is not None:
                    name = bucket.rsplit(":", 1)[-1]
                    model.add_resource(
                        f"arn:{model.partition}:s3:::{name}",
                        name,
                        "s3",
                        "bucket",
                        policy=document,
                        where=where,
                    )
        return model


def _lines(text: str, path: Path, json_mode: bool) -> dict[str, Location]:
    """Line of each logical id under ``Resources``."""

    display = _display(path)
    lines: dict[str, Location] = {}
    if json_mode:
        for match in re.finditer(
            r'^\s*"([A-Za-z0-9]+)"\s*:\s*\{\s*$', text, re.MULTILINE
        ):
            lines.setdefault(
                match.group(1), (display, text.count("\n", 0, match.start(1)) + 1)
            )
        return lines
    # The caller has already loaded ``text`` with this loader, so it composes.
    root = yaml.compose(text, Loader=_Loader)
    if isinstance(root, yaml.MappingNode):
        for key, value in root.value:
            if key.value == "Resources" and isinstance(value, yaml.MappingNode):
                for name, _ in value.value:
                    lines[name.value] = (display, name.start_mark.line + 1)
    return lines


def _display(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def read_cloudformation(
    path: Path, *, account: str | None = None, region: str = "us-east-1"
) -> IacModel:
    """Read a template file into an :class:`IacModel`."""

    try:
        text = path.read_text("utf-8-sig")
    except OSError as exc:
        raise IacError(f"could not read {path}: {exc}") from exc
    json_mode = text.lstrip().startswith("{")
    try:
        data = json.loads(text) if json_mode else yaml.load(text, Loader=_Loader)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise IacError(
            f"{path} is not valid {'JSON' if json_mode else 'YAML'}: {exc}"
        ) from exc
    template = CloudFormationTemplate(
        data, lines=_lines(text, path, json_mode), account=account, region=region
    )
    return template.build()
