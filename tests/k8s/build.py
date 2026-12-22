"""Small builders for ``kubectl get ... -o json`` style exports."""

from __future__ import annotations

from typing import Any


def rule(
    resources: list[str],
    verbs: list[str],
    *,
    groups: list[str] | None = None,
    names: list[str] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "apiGroups": groups if groups is not None else [""],
        "resources": resources,
        "verbs": verbs,
    }
    if names:
        out["resourceNames"] = names
    return out


def cluster_role(name: str, *rules: dict[str, Any]) -> dict[str, Any]:
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": name},
        "rules": list(rules),
    }


def role(namespace: str, name: str, *rules: dict[str, Any]) -> dict[str, Any]:
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": name, "namespace": namespace},
        "rules": list(rules),
    }


def subject(kind: str, name: str, namespace: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"kind": kind, "name": name}
    if namespace is not None:
        out["namespace"] = namespace
    if kind != "ServiceAccount":
        out["apiGroup"] = "rbac.authorization.k8s.io"
    return out


def cluster_binding(
    name: str, role_name: str, *subjects: dict[str, Any]
) -> dict[str, Any]:
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": name},
        "roleRef": {
            "kind": "ClusterRole",
            "name": role_name,
            "apiGroup": "rbac.authorization.k8s.io",
        },
        "subjects": list(subjects),
    }


def binding(
    namespace: str,
    name: str,
    role_name: str,
    *subjects: dict[str, Any],
    role_kind: str = "Role",
) -> dict[str, Any]:
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": name, "namespace": namespace},
        "roleRef": {
            "kind": role_kind,
            "name": role_name,
            "apiGroup": "rbac.authorization.k8s.io",
        },
        "subjects": list(subjects),
    }


def service_account(
    namespace: str, name: str, annotations: dict[str, str] | None = None
) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "annotations": annotations or {},
        },
    }


def pod(
    namespace: str, name: str, service_account_name: str, node: str = "node-1"
) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {"serviceAccountName": service_account_name, "nodeName": node},
    }


def token_secret(namespace: str, name: str, service_account_name: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "kubernetes.io/service-account-token",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "annotations": {"kubernetes.io/service-account.name": service_account_name},
        },
        "data": {"token": "bm90LWEtcmVhbC10b2tlbg=="},
    }


CLUSTER_ADMIN = cluster_role("cluster-admin", rule(["*"], ["*"], groups=["*"]))


def export(*items: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"kind": "List", "apiVersion": "v1", "items": [CLUSTER_ADMIN, *items], **extra}
