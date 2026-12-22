"""Kubernetes RBAC: each escalation vector, scope, admins, parsing, and the report."""

from __future__ import annotations

from typing import Any

import pytest

from tests.k8s.build import (
    binding,
    cluster_binding,
    cluster_role,
    export,
    pod,
    role,
    rule,
    service_account,
    subject,
    token_secret,
)
from trustmesh.k8s import (
    analyze_k8s,
    group_id,
    parse_k8s_export,
    sa_id,
    score_k8s,
    user_id,
)

C = "test"
ALICE = user_id(C, "alice")
ADMIN_SA = sa_id(C, "apps", "admin-sa")


def _admin_sa(namespace: str = "apps") -> list[dict[str, Any]]:
    return [
        service_account(namespace, "admin-sa"),
        cluster_binding(
            "admin-sa-is-admin",
            "cluster-admin",
            subject("ServiceAccount", "admin-sa", namespace),
        ),
    ]


def _grant(
    *rules: dict[str, Any], namespace: str | None = "apps"
) -> list[dict[str, Any]]:
    """Give alice ``rules``, in a namespace (Role) or cluster-wide (ClusterRole)."""

    if namespace is None:
        return [
            cluster_role("alice-role", *rules),
            cluster_binding("alice-binding", "alice-role", subject("User", "alice")),
        ]
    return [
        role(namespace, "alice-role", *rules),
        binding(namespace, "alice-binding", "alice-role", subject("User", "alice")),
    ]


def _paths(*items: dict[str, Any], **extra: Any) -> set[tuple[str, ...]]:
    _, _, result = analyze_k8s(export(*items, **extra), cluster=C)
    return {
        (p.source_id, *(f"{e.verb.value}>{e.dst}" for e in p.edges), *p.technique_ids)
        for p in result.escalation_paths
    }


def _sources(*items: dict[str, Any], **extra: Any) -> set[str]:
    return {p[0] for p in _paths(*items, **extra)}


def test_pod_create_runs_as_any_service_account_in_the_namespace() -> None:
    paths = _paths(*_admin_sa(), *_grant(rule(["pods"], ["create"])))
    assert (ALICE, f"can-run-as>{ADMIN_SA}", "k8s-pod-create") in paths


def test_workload_controllers_count_as_pod_create() -> None:
    paths = _paths(
        *_admin_sa(), *_grant(rule(["deployments"], ["create"], groups=["apps"]))
    )
    assert (ALICE, f"can-run-as>{ADMIN_SA}", "k8s-pod-create") in paths
    # The wrong API group grants nothing.
    assert not _sources(
        *_admin_sa(), *_grant(rule(["deployments"], ["create"], groups=[""]))
    )


def test_namespace_scope_is_respected() -> None:
    assert not _sources(*_admin_sa("kube-system"), *_grant(rule(["pods"], ["create"])))
    # A RoleBinding to a ClusterRole is scoped to the binding's namespace too.
    items = [
        *_admin_sa("kube-system"),
        cluster_role("pod-maker", rule(["pods"], ["create"])),
        binding(
            "apps",
            "alice-pods",
            "pod-maker",
            subject("User", "alice"),
            role_kind="ClusterRole",
        ),
    ]
    assert not _sources(*items)
    cluster_wide = [
        *_admin_sa("kube-system"),
        *_grant(rule(["pods"], ["create"]), namespace=None),
    ]
    assert ALICE in _sources(*cluster_wide)


def test_pod_exec_reaches_service_accounts_of_running_pods() -> None:
    exec_rule = rule(["pods/exec"], ["create"])
    assert not _sources(*_admin_sa(), *_grant(exec_rule))
    paths = _paths(*_admin_sa(), pod("apps", "worker", "admin-sa"), *_grant(exec_rule))
    assert (ALICE, f"can-run-as>{ADMIN_SA}", "k8s-pod-exec") in paths


def test_nodes_proxy_reaches_every_pod_service_account() -> None:
    items = [
        *_admin_sa("kube-system"),
        pod("kube-system", "controller", "admin-sa"),
        *_grant(rule(["nodes/proxy"], ["get"]), namespace=None),
    ]
    assert (
        ALICE,
        f"can-run-as>{sa_id(C, 'kube-system', 'admin-sa')}",
        "k8s-nodes-proxy",
    ) in _paths(*items)


def test_service_account_token_create_honors_resource_names() -> None:
    other = _grant(rule(["serviceaccounts/token"], ["create"], names=["builder"]))
    assert not _sources(*_admin_sa(), *other)
    named = _grant(rule(["serviceaccounts/token"], ["create"], names=["admin-sa"]))
    assert (ALICE, f"can-create-credential>{ADMIN_SA}", "k8s-sa-token-create") in _paths(
        *_admin_sa(), *named
    )


def test_reading_secrets_needs_a_token_secret_or_create() -> None:
    read = _grant(rule(["secrets"], ["get", "list"]))
    assert not _sources(*_admin_sa(), *read)
    with_secret = _paths(
        *_admin_sa(), token_secret("apps", "admin-sa-token", "admin-sa"), *read
    )
    assert (ALICE, f"can-create-credential>{ADMIN_SA}", "k8s-secret-token") in with_secret
    mint = _grant(rule(["secrets"], ["create", "get"]))
    assert (ALICE, f"can-create-credential>{ADMIN_SA}", "k8s-secret-token") in _paths(
        *_admin_sa(), *mint
    )


def test_secret_data_is_never_kept() -> None:
    model = parse_k8s_export(export(token_secret("apps", "t", "admin-sa")), cluster=C)
    assert model.token_secrets == {("apps", "admin-sa")}
    assert "bm90" not in repr(model)


def test_impersonation() -> None:
    masters = _paths(*_grant(rule(["groups"], ["impersonate"]), namespace=None))
    assert (
        ALICE,
        f"can-assume>{group_id(C, 'system:masters')}",
        "k8s-impersonate",
    ) in masters
    bob = [
        cluster_binding("bob-admin", "cluster-admin", subject("User", "bob")),
        *_grant(rule(["users"], ["impersonate"], names=["bob"]), namespace=None),
    ]
    assert (ALICE, f"can-assume>{user_id(C, 'bob')}", "k8s-impersonate") in _paths(*bob)
    carol = [
        cluster_binding("bob-admin", "cluster-admin", subject("User", "bob")),
        *_grant(rule(["users"], ["impersonate"], names=["carol"]), namespace=None),
    ]
    assert not _sources(*carol)
    sa = _paths(*_admin_sa(), *_grant(rule(["serviceaccounts"], ["impersonate"])))
    assert (ALICE, f"can-assume>{ADMIN_SA}", "k8s-impersonate") in sa


def test_bind_needs_create_and_an_admin_role() -> None:
    bind = rule(
        ["clusterroles"],
        ["bind"],
        groups=["rbac.authorization.k8s.io"],
        names=["cluster-admin"],
    )
    create = rule(
        ["clusterrolebindings"], ["create"], groups=["rbac.authorization.k8s.io"]
    )
    assert (ALICE, f"can-attach-policy-to>{ALICE}", "k8s-rbac-bind") in _paths(
        *_grant(bind, create, namespace=None)
    )
    assert not _sources(*_grant(bind, namespace=None))
    view_only = rule(
        ["clusterroles"], ["bind"], groups=["rbac.authorization.k8s.io"], names=["view"]
    )
    assert not _sources(*_grant(view_only, create, namespace=None))


def test_escalate_and_wildcards() -> None:
    escalate = rule(
        ["clusterroles"], ["escalate", "update"], groups=["rbac.authorization.k8s.io"]
    )
    assert (ALICE, f"can-attach-policy-to>{ALICE}", "k8s-rbac-escalate") in _paths(
        *_grant(escalate, namespace=None)
    )
    everything_rbac = rule(["*"], ["*"], groups=["rbac.authorization.k8s.io"])
    assert ALICE in _sources(*_grant(everything_rbac, namespace=None))


def test_admins_are_not_sources_and_groups_carry_grants() -> None:
    items = [
        *_admin_sa(),
        cluster_role("pod-maker", rule(["pods"], ["create"])),
        binding(
            "apps",
            "all-sas-make-pods",
            "pod-maker",
            subject("Group", "system:serviceaccounts:apps"),
            role_kind="ClusterRole",
        ),
        service_account("apps", "worker"),
    ]
    sources = _sources(*items)
    assert sa_id(C, "apps", "worker") in sources
    assert ADMIN_SA not in sources


def test_aws_auth_maps_iam_roles_into_groups() -> None:
    config = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "aws-auth", "namespace": "kube-system"},
        "data": {
            "mapRoles": "- rolearn: arn:aws:iam::1:role/ci\n  username: ci\n  groups: [system:masters]\n",
            "mapUsers": "- userarn: arn:aws:iam::1:user/ops\n  username: ops\n  groups: [ops]\n",
        },
    }
    model = parse_k8s_export(export(config), cluster=C)
    assert model.iam_mappings["arn:aws:iam::1:role/ci"] == ("ci", ("system:masters",))
    assert model.user_groups["ci"] == {"system:masters"}
    env, graph, _ = analyze_k8s(export(config), cluster=C)
    assert user_id(C, "ci") in graph.nodes
    assert {i.identity_id for i in env.identities} >= {
        user_id(C, "ci"),
        user_id(C, "ops"),
    }


def test_access_entries_map_cluster_admin_policy() -> None:
    model = parse_k8s_export(
        export(
            access_entries=[
                {
                    "principalArn": "arn:aws:iam::1:role/platform",
                    "kubernetesGroups": ["platform"],
                    "accessPolicies": [
                        {
                            "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"
                        }
                    ],
                },
                {"principalArn": "arn:aws:iam::1:role/viewer"},
            ]
        ),
        cluster=C,
    )
    username, groups = model.iam_mappings["arn:aws:iam::1:role/platform"]
    assert username == "arn:aws:iam::1:role/platform"
    assert "system:masters" in groups and "platform" in groups
    assert model.iam_mappings["arn:aws:iam::1:role/viewer"] == (
        "arn:aws:iam::1:role/viewer",
        (),
    )


@pytest.mark.parametrize(
    "shape",
    [
        lambda items: {"kind": "List", "items": items},
        lambda items: items,
        lambda items: {
            "serviceaccounts": {"items": items[:1]},
            "rest": {"items": items[1:]},
        },
    ],
)
def test_export_shapes(shape: Any) -> None:
    items = [service_account("apps", "a"), pod("apps", "p", "a")]
    model = parse_k8s_export(shape(items), cluster=C)
    assert ("apps", "a") in model.service_accounts
    assert model.pods[0].service_account == "a"


def test_cluster_name_from_export_and_defaults() -> None:
    model = parse_k8s_export(
        {"cluster": {"name": "prod", "oidc_issuer": "https://x/y"}, "items": []}
    )
    assert model.cluster == "prod"
    assert model.oidc_issuer == "x/y"
    assert parse_k8s_export({"items": []}).cluster == "cluster"
    pod_default = parse_k8s_export(
        {
            "items": [
                {"kind": "Pod", "metadata": {"name": "p", "namespace": "n"}, "spec": {}}
            ]
        }
    )
    assert pod_default.pods[0].service_account == "default"


def test_score_and_report_remediation() -> None:
    from trustmesh.cloud.report import build_cloud_report

    data = export(*_admin_sa(), *_grant(rule(["pods"], ["create"])))
    _, scored = score_k8s(data)
    assert scored and scored[0].path.technique_ids == ("k8s-pod-create",)
    report = build_cloud_report("k8s", data)
    assert report["cloud"] == "k8s"
    assert report["remediation"]["final_paths"] == 0
    assert report["remediation"]["edits"][0]["policy_id"].startswith("rolebinding/apps/")
