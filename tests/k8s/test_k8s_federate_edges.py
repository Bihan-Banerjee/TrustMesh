"""Edge cases of the Kubernetes export parser, its analysis, and the bridges."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from tests.k8s.build import (
    binding,
    cluster_binding,
    cluster_role,
    export,
    pod,
    rule,
    service_account,
    subject,
)
from trustmesh.federate import bridges, detect_cloud, federate
from trustmesh.ingest.aws import parse_trust_statements
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.ir.models import Identity, IdentityType
from trustmesh.k8s import analyze_k8s, sa_id
from trustmesh.k8s.model import parse_k8s_export

SCENARIO = Path(__file__).resolve().parents[2] / "scenarios" / "eks-irsa-escalation"
AWS = json.loads((SCENARIO / "aws.json").read_text("utf-8"))
K8S = json.loads((SCENARIO / "k8s.json").read_text("utf-8"))
ACCOUNT = "444455556666"
DEPLOYER = f"arn:aws:iam::{ACCOUNT}:role/eks-app-deployer"
C = "platform-eks"


def test_the_parser_skips_what_it_cannot_use() -> None:
    data = export(
        cluster_role(
            "odd",
            "not-a-rule",  # type: ignore[arg-type]
            {"nonResourceURLs": ["/healthz"], "verbs": ["get"]},
            rule(["pods"], ["get"]),
        ),
        cluster_binding(
            "subjects",
            "odd",
            subject("Robot", "r2"),
            {"kind": "User", "name": ""},
            subject("ServiceAccount", "sa", "apps"),
        ),
        {
            "kind": "Secret",
            "type": "Opaque",
            "metadata": {"name": "plain", "namespace": "apps"},
        },
        {
            "kind": "Secret",
            "type": "kubernetes.io/service-account-token",
            "metadata": {"name": "orphan", "namespace": "apps", "annotations": {}},
        },
        {
            "kind": "ConfigMap",
            "metadata": {"name": "aws-auth", "namespace": "default"},
            "data": {"mapRoles": "- rolearn: arn:aws:iam::1:role/x\n  username: x"},
        },
        {
            "kind": "ConfigMap",
            "metadata": {"name": "aws-auth", "namespace": "kube-system"},
            "data": {
                "mapRoles": "- username: no-arn\n- rolearn: arn:aws:iam::1:role/ok\n",
                "mapUsers": [{"userarn": "arn:aws:iam::1:user/u", "groups": ["dev"]}],
            },
        },
        access_entries=[
            {"username": "no-arn"},
            {
                "principalArn": "arn:aws:iam::1:role/viewer",
                "accessPolicies": [
                    {
                        "policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
                    }
                ],
            },
        ],
        pod_identity_associations=[{"namespace": "apps", "serviceAccount": ""}],
        nested={"deeper": [service_account("apps", "found"), "text", 3]},
    )
    side = {
        k: data.pop(k) for k in ("access_entries", "pod_identity_associations", "nested")
    }
    model = parse_k8s_export(
        {
            "listing": data,
            "nested": side["nested"],
            "access_entries": side["access_entries"],
            "pod_identity_associations": side["pod_identity_associations"],
        }
    )
    (odd,) = [r for (kind, _, name), r in model.roles.items() if name == "odd"]
    assert len(odd.rules) == 1
    (crb,) = [b for b in model.bindings if b.name == "subjects"]
    assert [(s.kind, s.name) for s in crb.subjects] == [("ServiceAccount", "sa")]
    assert model.token_secrets == set()
    assert set(model.iam_mappings) == {
        "arn:aws:iam::1:role/ok",
        "arn:aws:iam::1:user/u",
        "arn:aws:iam::1:role/viewer",
    }
    assert model.iam_mappings["arn:aws:iam::1:role/viewer"][1] == ()
    assert model.pod_identity == []
    assert ("apps", "found") in model.service_accounts


def test_bindings_to_missing_roles_and_actors_that_are_their_own_targets() -> None:
    data = export(
        cluster_role(
            "proxy", rule(["nodes/proxy"], ["get"]), rule(["pods/exec"], ["create"])
        ),
        binding("apps", "dangling", "no-such-role", subject("User", "dev")),
        cluster_binding("runner", "proxy", subject("ServiceAccount", "worker", "apps")),
        service_account("apps", "worker"),
        service_account("apps", "other"),
        pod("apps", "w", "worker"),
        pod("apps", "o", "other"),
    )
    _, graph, _ = analyze_k8s(data)
    worker = sa_id("cluster", "apps", "worker")
    targets = {e.dst for e in graph.out_edges(worker)}
    assert sa_id("cluster", "apps", "other") in targets
    assert worker not in targets


# -- federation bridges -------------------------------------------------------------


def test_bridge_helpers() -> None:
    assert bridges._oidc_issuer("arn:aws:iam::1:oidc-provider/x") is None
    assert bridges._oidc_issuer("Federated:cognito-identity.amazonaws.com") is None
    trust = parse_trust_statements(
        {
            "Statement": [
                {"Effect": "Allow", "NotAction": "sts:TagSession", "Principal": "*"},
                {
                    "Effect": "Allow",
                    "NotAction": "sts:AssumeRoleWithWebIdentity",
                    "Principal": "*",
                },
            ]
        },
        role_id="r",
    )
    assert bridges._allows(trust[0], "sts:AssumeRoleWithWebIdentity")
    assert not bridges._allows(trust[1], "sts:AssumeRoleWithWebIdentity")
    services = {"a@p.iam", "b@p.iam"}
    assert bridges._gcp_sa_targets({"resource": "a@p.iam"}, services) == ["a@p.iam"]
    assert bridges._gcp_sa_targets(
        {"resource": "projects/p/serviceAccounts/b@p.iam"}, services
    ) == ["b@p.iam"]
    assert bridges._gcp_sa_targets({}, services) == ["a@p.iam", "b@p.iam"]


def _deployer(aws: dict[str, Any]) -> dict[str, Any]:
    return next(i for i in aws["identities"] if i["name"] == "eks-app-deployer")


def test_a_deny_that_might_apply_gates_the_bridge_and_a_proven_allow_wins() -> None:
    aws = copy.deepcopy(AWS)
    trust = _deployer(aws)["trust_policy"]
    allow = trust[0]
    trust.insert(
        0,
        {
            **allow,
            "sid": "Tagged",
            "conditions": [
                *allow["conditions"],
                {
                    "operator": "StringEquals",
                    "key": "aws:PrincipalTag/x",
                    "values": ["y"],
                },
            ],
        },
    )
    trust.append({**allow, "sid": "Later"})
    trust.append(
        {
            **allow,
            "sid": "MaybeDeny",
            "effect": "Deny",
            "conditions": [
                {
                    "operator": "StringEquals",
                    "key": "aws:RequestTag/stop",
                    "values": ["1"],
                }
            ],
        }
    )
    analysis = federate([aws, K8S])
    bridge = next(
        e for e in analysis.graph.edges if e.dst == DEPLOYER and e.src.startswith("k8s:")
    )
    assert bridge.granted_by[0].sid != "Tagged"  # the proven allow replaced it
    assert bridge.confidence.value == "conditional"
    assert any("RequestTag/stop" in g for g in bridge.gating_conditions)


def test_annotated_roles_without_an_issuer_need_an_oidc_trust() -> None:
    unknown = copy.deepcopy(K8S)
    del unknown["cluster"]["oidc_issuer"]
    aws = copy.deepcopy(AWS)
    for statement in _deployer(aws)["trust_policy"]:
        statement["principals"] = [f"arn:aws:iam::{ACCOUNT}:root"]
    analysis = federate([aws, unknown])
    assert not [
        e for e in analysis.graph.edges if e.dst == DEPLOYER and e.src.startswith("k8s:")
    ]


def test_mappings_and_access_entries_skip_what_is_not_there() -> None:
    k8s = copy.deepcopy(K8S)
    k8s["cluster"]["arn"] = f"arn:aws:eks:us-east-1:{ACCOUNT}:cluster/{C}"
    k8s.setdefault("access_entries", []).append(
        {
            "principalArn": f"arn:aws:iam::{ACCOUNT}:role/not-in-aws",
            "kubernetesGroups": ["view"],
        }
    )
    aws = copy.deepcopy(AWS)
    aws["identities"].append(
        Identity(
            identity_id=f"arn:aws:iam::{ACCOUNT}:group/ops",
            name="ops",
            type=IdentityType.GROUP,
            account=ACCOUNT,
        ).model_dump(mode="json")
    )
    analysis = federate([aws, k8s])
    sources = {
        e.src
        for e in analysis.graph.edges
        if e.action.startswith("aws-auth") or "access" in e.action
    }
    assert f"arn:aws:iam::{ACCOUNT}:role/not-in-aws" not in sources
    assert f"arn:aws:iam::{ACCOUNT}:group/ops" not in sources


def test_gke_and_aks_bridges_need_their_anchors() -> None:
    from tests.k8s.test_federate import AKS_CLUSTER, AZURE, GCP, GKE_CLUSTER

    cluster = copy.deepcopy(GKE_CLUSTER)
    del cluster["cluster"]["project"]
    gcp = copy.deepcopy(GCP)
    gcp["project_id"] = ""
    assert "gke-workload-identity" not in federate([cluster, gcp]).bridges.counts
    gcp = copy.deepcopy(GCP)
    gcp["bindings"][1]["members"].append("user:someone@example.com")
    assert federate([GKE_CLUSTER, gcp]).bridges.counts == {"gke-workload-identity": 1}
    aks = copy.deepcopy(AKS_CLUSTER)
    del aks["cluster"]["oidc_issuer"]
    assert "aks-workload-identity" not in federate([aks, AZURE]).bridges.counts
    azure = copy.deepcopy(AZURE)
    azure["federated_credentials"].append(
        {
            "identity_id": "mi-1",
            "issuer": "https://aks.example/issuer",
            "subject": "system:serviceaccount:apps:ghost",
        }
    )
    assert federate([AKS_CLUSTER, azure]).bridges.counts == {"aks-workload-identity": 1}


def test_detecting_an_environment_object() -> None:
    assert detect_cloud(build_starter_org()) == "aws"


def test_merging_keeps_the_first_copy_of_a_node_and_unknown_ids_are_azure() -> None:
    from trustmesh.federate import _cloud_of, _merge
    from trustmesh.graph.model import GraphNode, IdentityGraph, NodeKind

    first, second = IdentityGraph(), IdentityGraph()
    first.add_node(GraphNode("n", NodeKind.IDENTITY, "first"))
    second.add_node(GraphNode("n", NodeKind.IDENTITY, "second"))
    _merge(first, second)
    assert first.nodes["n"].label == "first"
    assert _cloud_of("mi-1") == "azure"
