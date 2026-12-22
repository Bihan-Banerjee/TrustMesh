"""Parse a Kubernetes RBAC export into a model.

Input is ``kubectl get serviceaccounts,roles,clusterroles,rolebindings,
clusterrolebindings,pods,configmaps -A -o json`` output: a ``List``, a bare list of
objects, or a dict of such lists. Secrets are optional and only their metadata is
read (the ``data`` of every Secret is dropped on parse), so export them with
``kubectl get secrets -A -o json | jq 'del(.items[].data)'``.

An optional top-level ``cluster`` object names the cluster and, for federation, its
provider, account or project, ARN, and OIDC issuer. ``access_entries`` (EKS access
entries) and ``pod_identity_associations`` (EKS Pod Identity) may sit beside it,
as returned by ``aws eks list-access-entries`` / ``describe-access-entry`` and
``list-pod-identity-associations``.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import yaml

RBAC_GROUP = "rbac.authorization.k8s.io"
MASTERS = "system:masters"
_CLUSTER_ADMIN_POLICY = "AmazonEKSClusterAdminPolicy"


@dataclass(frozen=True)
class Rule:
    """One PolicyRule of a Role or ClusterRole."""

    api_groups: frozenset[str]
    resources: frozenset[str]
    verbs: frozenset[str]
    resource_names: frozenset[str] = frozenset()

    def allows(
        self, verb: str, resource: str, group: str = "", name: str | None = None
    ) -> bool:
        """Whether the rule allows ``verb`` on ``resource`` (``name``: one object).

        ``name=None`` asks about every object of the resource, which a rule
        restricted by ``resourceNames`` does not grant.
        """

        if "*" not in self.verbs and verb not in self.verbs:
            return False
        if "*" not in self.api_groups and group not in self.api_groups:
            return False
        if not _resource_matches(self.resources, resource):
            return False
        if self.resource_names:
            return name is not None and name in self.resource_names
        return True


def _resource_matches(patterns: frozenset[str], resource: str) -> bool:
    if "*" in patterns or resource in patterns:
        return True
    base, _, sub = resource.partition("/")
    if sub:
        return f"{base}/*" in patterns or f"*/{sub}" in patterns
    return False


@dataclass(frozen=True)
class RoleDef:
    kind: str  # Role or ClusterRole
    name: str
    namespace: str | None
    rules: tuple[Rule, ...]


@dataclass(frozen=True)
class Subject:
    kind: str  # User, Group or ServiceAccount
    name: str
    namespace: str | None = None


@dataclass(frozen=True)
class Binding:
    kind: str  # RoleBinding or ClusterRoleBinding
    name: str
    namespace: str | None
    role_kind: str
    role_name: str
    subjects: tuple[Subject, ...]

    @property
    def policy_id(self) -> str:
        if self.namespace is None:
            return f"clusterrolebinding/{self.name}"
        return f"rolebinding/{self.namespace}/{self.name}"

    @property
    def role_key(self) -> tuple[str, str | None, str]:
        namespace = self.namespace if self.role_kind == "Role" else None
        return (self.role_kind, namespace, self.role_name)


@dataclass(frozen=True)
class Pod:
    namespace: str
    name: str
    service_account: str
    node: str = ""


@dataclass(frozen=True)
class ServiceAccount:
    namespace: str
    name: str
    annotations: tuple[tuple[str, str], ...] = ()

    def annotation(self, key: str) -> str:
        return dict(self.annotations).get(key, "")


@dataclass
class K8sModel:
    """One cluster's RBAC objects, workloads, and IAM mappings."""

    cluster: str = "cluster"
    provider: str = ""
    account: str = ""
    project: str = ""
    arn: str = ""
    oidc_issuer: str = ""
    roles: dict[tuple[str, str | None, str], RoleDef] = field(default_factory=dict)
    bindings: list[Binding] = field(default_factory=list)
    pods: list[Pod] = field(default_factory=list)
    service_accounts: dict[tuple[str, str], ServiceAccount] = field(default_factory=dict)
    token_secrets: set[tuple[str, str]] = field(default_factory=set)
    # IAM principal ARN -> (Kubernetes username, groups), from aws-auth or access entries.
    iam_mappings: dict[str, tuple[str, tuple[str, ...]]] = field(default_factory=dict)
    user_groups: dict[str, set[str]] = field(default_factory=dict)
    pod_identity: list[tuple[str, str, str]] = field(default_factory=list)  # ns, sa, role

    def namespaces(self) -> set[str]:
        found = {ns for ns, _ in self.service_accounts}
        found.update(p.namespace for p in self.pods)
        found.update(b.namespace for b in self.bindings if b.namespace is not None)
        return found

    def role_for(self, binding: Binding) -> RoleDef | None:
        return self.roles.get(binding.role_key)


_SIDE_KEYS = frozenset({"cluster", "access_entries", "pod_identity_associations"})


def _objects(data: Any) -> Iterator[dict[str, Any]]:
    if isinstance(data, list):
        for item in data:
            yield from _objects(item)
    elif isinstance(data, dict):
        if isinstance(data.get("items"), list):
            yield from _objects(data["items"])
        elif "kind" in data and "metadata" in data:
            yield data
        else:
            for key, value in data.items():
                if key not in _SIDE_KEYS and isinstance(value, dict | list):
                    yield from _objects(value)


def _rules(raw: Any) -> tuple[Rule, ...]:
    rules: list[Rule] = []
    for entry in raw or []:
        if not isinstance(entry, dict) or (
            "nonResourceURLs" in entry and not entry.get("resources")
        ):
            continue
        rules.append(
            Rule(
                api_groups=frozenset(str(g) for g in entry.get("apiGroups") or [""]),
                resources=frozenset(str(r) for r in entry.get("resources") or []),
                verbs=frozenset(str(v) for v in entry.get("verbs") or []),
                resource_names=frozenset(
                    str(n) for n in entry.get("resourceNames") or []
                ),
            )
        )
    return tuple(rules)


def _subjects(raw: Any, namespace: str | None) -> tuple[Subject, ...]:
    out: list[Subject] = []
    for entry in raw or []:
        kind = str(entry.get("kind", ""))
        name = str(entry.get("name", ""))
        if kind not in {"User", "Group", "ServiceAccount"} or not name:
            continue
        ns = entry.get("namespace") or (namespace if kind == "ServiceAccount" else None)
        out.append(Subject(kind, name, str(ns) if ns else None))
    return tuple(out)


def _map_aws_auth(model: K8sModel, data: dict[str, Any]) -> None:
    for key, arn_key in (("mapRoles", "rolearn"), ("mapUsers", "userarn")):
        raw = data.get(key)
        if not raw:
            continue
        entries = yaml.safe_load(raw) if isinstance(raw, str) else raw
        for entry in entries or []:
            arn = str(entry.get(arn_key, ""))
            if not arn:
                continue
            username = str(entry.get("username") or arn)
            groups = tuple(str(g) for g in entry.get("groups") or [])
            model.iam_mappings[arn] = (username, groups)


def _map_access_entries(model: K8sModel, entries: Any) -> None:
    for entry in entries or []:
        arn = str(entry.get("principalArn", ""))
        if not arn:
            continue
        groups = [str(g) for g in entry.get("kubernetesGroups") or []]
        for policy in entry.get("accessPolicies") or []:
            if str(policy.get("policyArn", "")).endswith(_CLUSTER_ADMIN_POLICY):
                groups.append(MASTERS)
        username = str(entry.get("username") or arn)
        model.iam_mappings[arn] = (username, tuple(dict.fromkeys(groups)))


def parse_k8s_export(export: Any, *, cluster: str | None = None) -> K8sModel:
    """Parse an export (see the module docstring) into a :class:`K8sModel`."""

    info = export.get("cluster", {}) if isinstance(export, dict) else {}
    info = info if isinstance(info, dict) else {}
    issuer = str(info.get("oidc_issuer", ""))
    model = K8sModel(
        cluster=cluster or str(info.get("name") or "cluster"),
        provider=str(info.get("provider", "")).lower(),
        account=str(info.get("account", "")),
        project=str(info.get("project", "")),
        arn=str(info.get("arn", "")),
        oidc_issuer=issuer.removeprefix("https://").rstrip("/"),
    )
    for obj in _objects(export):
        kind = str(obj.get("kind", ""))
        meta = obj.get("metadata") or {}
        name = str(meta.get("name", ""))
        namespace = meta.get("namespace")
        namespace = str(namespace) if namespace else None
        if kind in {"Role", "ClusterRole"}:
            ns = namespace if kind == "Role" else None
            model.roles[(kind, ns, name)] = RoleDef(
                kind, name, ns, _rules(obj.get("rules"))
            )
        elif kind in {"RoleBinding", "ClusterRoleBinding"}:
            ref = obj.get("roleRef") or {}
            model.bindings.append(
                Binding(
                    kind=kind,
                    name=name,
                    namespace=namespace if kind == "RoleBinding" else None,
                    role_kind=str(ref.get("kind", "ClusterRole")),
                    role_name=str(ref.get("name", "")),
                    subjects=_subjects(obj.get("subjects"), namespace),
                )
            )
        elif kind == "ServiceAccount" and namespace:
            annotations = meta.get("annotations") or {}
            model.service_accounts[(namespace, name)] = ServiceAccount(
                namespace,
                name,
                tuple(sorted((str(k), str(v)) for k, v in annotations.items())),
            )
        elif kind == "Pod" and namespace:
            spec = obj.get("spec") or {}
            sa = str(
                spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
            )
            model.pods.append(Pod(namespace, name, sa, str(spec.get("nodeName", ""))))
        elif kind == "Secret" and namespace:
            # Only metadata is read; the secret's data is never kept.
            annotations = meta.get("annotations") or {}
            owner = annotations.get("kubernetes.io/service-account.name")
            if obj.get("type") == "kubernetes.io/service-account-token" and owner:
                model.token_secrets.add((namespace, str(owner)))
        elif kind == "ConfigMap" and name == "aws-auth" and namespace == "kube-system":
            _map_aws_auth(model, obj.get("data") or {})

    if isinstance(export, dict):
        _map_access_entries(model, export.get("access_entries"))
        for entry in export.get("pod_identity_associations") or []:
            ns = str(entry.get("namespace", ""))
            sa = str(entry.get("serviceAccount", ""))
            role_arn = str(entry.get("roleArn", ""))
            if ns and sa and role_arn:
                model.pod_identity.append((ns, sa, role_arn))

    for username, groups in model.iam_mappings.values():
        model.user_groups.setdefault(username, set()).update(groups)
    # Pods name service accounts that the export may not list.
    for p in model.pods:
        model.service_accounts.setdefault(
            (p.namespace, p.service_account),
            ServiceAccount(p.namespace, p.service_account),
        )
    return model
