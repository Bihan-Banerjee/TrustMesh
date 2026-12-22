"""Read a live cluster's RBAC (read-only) into a ``kubectl get -o json`` style export.

Needs the ``k8s`` extra (the official ``kubernetes`` client). Both a kubeconfig
file and a context name are required: TrustMesh never falls back to the default
context, so a scan cannot land on the wrong cluster because of whatever context
happens to be current. Only ``list`` calls are made. Token secrets are listed
with a field selector for ``kubernetes.io/service-account-token`` and their
``data`` is dropped before anything is kept, so no token leaves this function.
"""

from __future__ import annotations

from typing import Any

_TOKEN_SECRETS = "type=kubernetes.io/service-account-token"


def _client_module() -> Any:
    try:
        import kubernetes
    except ImportError as exc:  # pragma: no cover - exercised without the extra
        raise ImportError(
            "live Kubernetes ingestion needs the 'k8s' extra: pip install 'trustmesh[k8s]'"
        ) from exc
    return kubernetes


def _items(api_client: Any, response: Any, kind: str) -> list[dict[str, Any]]:
    data = api_client.sanitize_for_serialization(response)
    items = data.get("items", []) if isinstance(data, dict) else []
    for item in items:
        item.setdefault("kind", kind)
        if kind == "Secret":
            item.pop("data", None)
            item.pop("stringData", None)
    return items


def ingest_k8s_live(
    kubeconfig: str,
    context: str,
    *,
    cluster: dict[str, Any] | None = None,
    include_token_secrets: bool = False,
    kubernetes: Any = None,
) -> dict[str, Any]:
    """List the cluster's RBAC objects, service accounts, pods and aws-auth."""

    if not kubeconfig or not context:
        raise ValueError("both a kubeconfig path and a context name are required")
    k8s = kubernetes or _client_module()
    api_client = k8s.config.new_client_from_config(
        config_file=kubeconfig, context=context
    )
    core = k8s.client.CoreV1Api(api_client)
    rbac = k8s.client.RbacAuthorizationV1Api(api_client)

    items: list[dict[str, Any]] = []
    items += _items(api_client, rbac.list_cluster_role(), "ClusterRole")
    items += _items(api_client, rbac.list_cluster_role_binding(), "ClusterRoleBinding")
    items += _items(api_client, rbac.list_role_for_all_namespaces(), "Role")
    items += _items(
        api_client, rbac.list_role_binding_for_all_namespaces(), "RoleBinding"
    )
    items += _items(
        api_client, core.list_service_account_for_all_namespaces(), "ServiceAccount"
    )
    items += _items(api_client, core.list_pod_for_all_namespaces(), "Pod")
    items += _items(
        api_client,
        core.list_namespaced_config_map(
            "kube-system", field_selector="metadata.name=aws-auth"
        ),
        "ConfigMap",
    )
    if include_token_secrets:
        items += _items(
            api_client,
            core.list_secret_for_all_namespaces(field_selector=_TOKEN_SECRETS),
            "Secret",
        )
    export: dict[str, Any] = {"kind": "List", "apiVersion": "v1", "items": items}
    export["cluster"] = {"name": context, **(cluster or {})}
    return export
