"""Federation: bridges between clusters and clouds, and cross-boundary paths."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from tests.k8s.build import binding, export, role, rule, service_account, subject
from trustmesh.cli.main import app
from trustmesh.federate import (
    build_federated_report,
    crosses_boundary,
    detect_cloud,
    federate,
)
from trustmesh.k8s import sa_id, user_id

SCENARIO = Path(__file__).resolve().parents[2] / "scenarios" / "eks-irsa-escalation"
AWS = json.loads((SCENARIO / "aws.json").read_text("utf-8"))
K8S = json.loads((SCENARIO / "k8s.json").read_text("utf-8"))
ACCOUNT = "444455556666"
ISSUER = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
DEPLOYER = f"arn:aws:iam::{ACCOUNT}:role/eks-app-deployer"
ADMIN = f"arn:aws:iam::{ACCOUNT}:role/platform-admin"
C = "platform-eks"


def _chains(analysis: Any) -> set[tuple[str, ...]]:
    return {
        (p.source_id, *(e.dst for e in p.edges)) for p in analysis.result.escalation_paths
    }


def _role(env: dict[str, Any], name: str) -> dict[str, Any]:
    return next(i for i in env["identities"] if i["name"] == name)


def test_scenario_finds_the_cross_cloud_chain() -> None:
    analysis = federate([AWS, K8S])
    dev = user_id(C, "dev@example.com")
    assert (dev, sa_id(C, "apps", "deployer"), DEPLOYER, ADMIN) in _chains(analysis)
    # The reverse direction: an IAM role mapped to system:masters is cluster admin.
    assert (
        f"arn:aws:iam::{ACCOUNT}:user/build-bot",
        f"arn:aws:iam::{ACCOUNT}:role/ci-runner",
        user_id(C, "ci-runner"),
    ) in _chains(analysis)
    assert analysis.bridges.counts == {"irsa": 2, "iam-mapping": 1}
    # Neither half alone has the developer's path.
    from trustmesh.k8s import analyze_k8s

    assert not analyze_k8s(K8S)[2].escalation_paths


def test_irsa_sub_condition_is_evaluated_per_service_account() -> None:
    analysis = federate([AWS, K8S])
    edges = {
        (e.src, e.dst)
        for e in analysis.graph.edges
        if e.action == "sts:AssumeRoleWithWebIdentity"
    }
    metrics = f"arn:aws:iam::{ACCOUNT}:role/metrics-reader"
    assert (sa_id(C, "monitoring", "metrics"), metrics) in edges
    assert (sa_id(C, "apps", "default"), metrics) not in edges
    assert (sa_id(C, "apps", "default"), DEPLOYER) not in edges


def test_a_trust_without_sub_admits_every_service_account() -> None:
    aws = copy.deepcopy(AWS)
    statement = _role(aws, "eks-app-deployer")["trust_policy"][0]
    statement["conditions"] = [
        c for c in statement["conditions"] if c["key"].endswith(":aud")
    ]
    analysis = federate([aws, K8S])
    assert (
        user_id(C, "dev@example.com"),
        sa_id(C, "apps", "default"),
        DEPLOYER,
        ADMIN,
    ) in (_chains(analysis))


def test_unknown_condition_makes_the_bridge_conditional() -> None:
    aws = copy.deepcopy(AWS)
    _role(aws, "eks-app-deployer")["trust_policy"][0]["conditions"].append(
        {
            "operator": "StringEquals",
            "key": "aws:PrincipalTag/team",
            "values": ["platform"],
        }
    )
    analysis = federate([aws, K8S])
    bridge = next(
        e for e in analysis.graph.edges if e.dst == DEPLOYER and e.src.startswith("k8s:")
    )
    assert bridge.confidence.value == "conditional"
    assert any("PrincipalTag" in g for g in bridge.gating_conditions)


def test_deny_in_the_trust_blocks_the_bridge() -> None:
    aws = copy.deepcopy(AWS)
    trust = _role(aws, "eks-app-deployer")["trust_policy"]
    trust.append({**trust[0], "sid": "DenyAll", "effect": "Deny", "conditions": []})
    analysis = federate([aws, K8S])
    assert not [
        e for e in analysis.graph.edges if e.dst == DEPLOYER and e.src.startswith("k8s:")
    ]


def test_wrong_issuer_and_unknown_issuer() -> None:
    other = copy.deepcopy(K8S)
    other["cluster"]["oidc_issuer"] = "https://oidc.eks.us-east-1.amazonaws.com/id/OTHER"
    assert "irsa" not in federate([AWS, other]).bridges.counts
    unknown = copy.deepcopy(K8S)
    del unknown["cluster"]["oidc_issuer"]
    analysis = federate([AWS, unknown])
    bridges = [
        e for e in analysis.graph.edges if e.action == "sts:AssumeRoleWithWebIdentity"
    ]
    # Only the annotated service accounts, and unproven.
    assert {e.src for e in bridges} == {
        sa_id(C, "apps", "deployer"),
        sa_id(C, "monitoring", "metrics"),
    }
    assert all(e.confidence.value == "conditional" for e in bridges)


def test_pod_identity_requires_the_service_trust() -> None:
    aws = copy.deepcopy(AWS)
    aws["identities"].append(
        {
            "identity_id": f"arn:aws:iam::{ACCOUNT}:role/pod-admin",
            "name": "pod-admin",
            "type": "role",
            "account": ACCOUNT,
            "attached_policy_ids": ["arn:aws:iam::aws:policy/AdministratorAccess"],
            "trust_policy": [
                {
                    "sid": "PodIdentity",
                    "effect": "Allow",
                    "actions": ["sts:AssumeRole", "sts:TagSession"],
                    "principals": ["Service:pods.eks.amazonaws.com"],
                }
            ],
        }
    )
    k8s = copy.deepcopy(K8S)
    k8s["pod_identity_associations"] = [
        {
            "namespace": "apps",
            "serviceAccount": "default",
            "roleArn": f"arn:aws:iam::{ACCOUNT}:role/pod-admin",
        },
        {"namespace": "apps", "serviceAccount": "default", "roleArn": DEPLOYER},
        {
            "namespace": "apps",
            "serviceAccount": "default",
            "roleArn": "arn:aws:iam::1:role/gone",
        },
    ]
    analysis = federate([aws, k8s])
    assert analysis.bridges.counts["pod-identity"] == 1
    path = next(
        p
        for p in analysis.result.escalation_paths
        if p.source_id == user_id(C, "dev@example.com")
        and p.target_id.endswith("role/pod-admin")
    )
    assert path.technique_ids == ("k8s-pod-create", "eks-pod-identity")


def test_iam_identity_that_can_create_access_entries_is_cluster_admin() -> None:
    aws = copy.deepcopy(AWS)
    aws["policies"]["arn:aws:iam::444455556666:policy/build-bot"]["statements"].append(
        {
            "sid": "ManageAccess",
            "effect": "Allow",
            "actions": ["eks:CreateAccessEntry", "eks:AssociateAccessPolicy"],
            "resources": [f"arn:aws:eks:us-east-1:{ACCOUNT}:cluster/platform-eks"],
        }
    )
    k8s = copy.deepcopy(K8S)
    assert "access-entry" not in federate([aws, k8s]).bridges.counts  # no cluster ARN
    k8s["cluster"]["arn"] = f"arn:aws:eks:us-east-1:{ACCOUNT}:cluster/platform-eks"
    analysis = federate([aws, k8s])
    assert analysis.bridges.counts["access-entry"] == 1
    assert (
        f"arn:aws:iam::{ACCOUNT}:user/build-bot",
        f"k8s:{C}:group:system:masters",
    ) in (_chains(analysis))


GKE_CLUSTER = export(
    service_account(
        "apps",
        "web",
        {"iam.gke.io/gcp-service-account": "admin@p.iam.gserviceaccount.com"},
    ),
    role("apps", "pods", rule(["pods"], ["create"])),
    binding("apps", "dev-pods", "pods", subject("User", "dev")),
    cluster={"name": "gke-1", "provider": "gke", "project": "p"},
)
GCP = {
    "project_id": "p",
    "service_accounts": ["admin@p.iam.gserviceaccount.com"],
    "bindings": [
        {
            "role": "roles/owner",
            "members": ["serviceAccount:admin@p.iam.gserviceaccount.com"],
        },
        {
            "role": "roles/iam.workloadIdentityUser",
            "resource": "serviceAccount:admin@p.iam.gserviceaccount.com",
            "members": [
                "serviceAccount:p.svc.id.goog[apps/web]",
                "serviceAccount:p.svc.id.goog[apps/gone]",
            ],
        },
    ],
}


def test_gke_workload_identity() -> None:
    analysis = federate([GKE_CLUSTER, GCP])
    assert analysis.bridges.counts == {"gke-workload-identity": 1}
    assert (
        user_id("gke-1", "dev"),
        sa_id("gke-1", "apps", "web"),
        "serviceAccount:admin@p.iam.gserviceaccount.com",
    ) in _chains(analysis)
    project_wide = copy.deepcopy(GCP)
    del project_wide["bindings"][1]["resource"]
    assert federate([GKE_CLUSTER, project_wide]).bridges.counts == {
        "gke-workload-identity": 1
    }


AKS_CLUSTER = export(
    service_account("apps", "web", {"azure.workload.identity/client-id": "c-1"}),
    role("apps", "pods", rule(["pods"], ["create"])),
    binding("apps", "dev-pods", "pods", subject("User", "dev")),
    cluster={
        "name": "aks-1",
        "provider": "aks",
        "oidc_issuer": "https://aks.example/issuer/",
    },
)
AZURE = {
    "subscription_id": "sub-1",
    "principals": [{"id": "mi-1", "name": "deploy-mi", "type": "ServicePrincipal"}],
    "role_definitions": [{"id": "owner", "name": "Owner", "actions": ["*"]}],
    "role_assignments": [
        {
            "scope": "/subscriptions/sub-1",
            "principal_id": "mi-1",
            "role_definition_id": "owner",
        }
    ],
    "federated_credentials": [
        {
            "identity_id": "mi-1",
            "issuer": "https://aks.example/issuer",
            "subject": "system:serviceaccount:apps:web",
        },
        {
            "identity_id": "mi-1",
            "issuer": "https://elsewhere",
            "subject": "system:serviceaccount:apps:web",
        },
        {
            "identity_id": "mi-1",
            "issuer": "https://aks.example/issuer",
            "subject": "repo:org/x",
        },
    ],
}


def test_aks_workload_identity() -> None:
    analysis = federate([AKS_CLUSTER, AZURE])
    assert analysis.bridges.counts == {"aks-workload-identity": 1}
    assert (user_id("aks-1", "dev"), sa_id("aks-1", "apps", "web"), "mi-1") in _chains(
        analysis
    )


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (AWS, "aws"),
        (K8S, "k8s"),
        ([], "k8s"),
        (AZURE, "azure"),
        (GCP, "gcp"),
    ],
)
def test_detect_cloud(data: Any, kind: str) -> None:
    assert detect_cloud(data) == kind


def test_detect_and_merge_errors() -> None:
    with pytest.raises(ValueError, match="unrecognized"):
        detect_cloud({"hello": 1})
    with pytest.raises(ValueError, match="JSON object"):
        detect_cloud("text")
    with pytest.raises(ValueError, match="at most one AWS"):
        federate([AWS, AWS])
    with pytest.raises(ValueError, match="two clusters"):
        federate([K8S, K8S])


def test_federated_report_payload() -> None:
    report = build_federated_report([AWS, K8S])
    assert report["cloud"] == "federated"
    assert report["sources"] == ["aws", "k8s"]
    assert report["bridges"] == {"iam-mapping": 1, "irsa": 2}
    assert sum(f["crosses_boundary"] for f in report["findings"]) == 4
    clouds = {n["attributes"]["cloud"] for n in report["graph"]["nodes"]}
    assert clouds == {"aws", "k8s"}
    assert any(e["attributes"]["bridge"] for e in report["graph"]["edges"])
    assert report["remediation"]["edits"]
    without_aws = build_federated_report([GKE_CLUSTER, GCP])
    assert without_aws["environment_id"] == "federated"
    assert {n["attributes"]["cloud"] for n in without_aws["graph"]["nodes"]} == {
        "k8s",
        "gcp",
    }


def _cli(*args: str) -> tuple[int, str]:
    result = CliRunner().invoke(app, list(args), env={"COLUMNS": "200", "NO_COLOR": "1"})
    return result.exit_code, result.output


def test_cli_analyze_federate(tmp_path: Path) -> None:
    out = tmp_path / "findings.json"
    code, output = _cli(
        "analyze",
        str(SCENARIO / "aws.json"),
        "--federate",
        str(SCENARIO / "k8s.json"),
        "--explain",
        "--out",
        str(out),
    )
    assert code == 0, output
    assert "4 cross a cloud or cluster boundary" in output
    assert "exchange the service-account token for role eks-app-deployer" in output
    assert "authenticate to the cluster as ci-runner" in output
    assert len(json.loads(out.read_text("utf-8"))["findings"]) == 5


def test_cli_federate_errors(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"hello": 1}', encoding="utf-8")
    code, output = _cli("analyze", str(SCENARIO / "aws.json"), "--federate", str(bad))
    assert code == 2 and "unrecognized export" in output
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    code, output = _cli("analyze", str(SCENARIO / "aws.json"), "--federate", str(broken))
    assert code == 2 and "not valid JSON" in output
    code, output = _cli(
        "analyze", str(SCENARIO / "aws.json"), "--federate", str(tmp_path / "no")
    )
    assert code == 2 and "file not found" in output


def test_cli_k8s(tmp_path: Path) -> None:
    from tests.k8s.build import cluster_binding
    from tests.k8s.build import service_account as sa

    data = export(
        sa("apps", "admin-sa"),
        cluster_binding(
            "admin", "cluster-admin", subject("ServiceAccount", "admin-sa", "apps")
        ),
        role("apps", "pods", rule(["pods"], ["create"])),
        binding("apps", "dev-pods", "pods", subject("User", "dev")),
    )
    path = tmp_path / "cluster.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    sarif = tmp_path / "k8s.sarif"
    code, output = _cli(
        "k8s", str(path), "--cluster", "prod", "--explain", "--sarif", str(sarif)
    )
    assert code == 0, output
    assert "1 Kubernetes escalation findings" in output
    assert "create pods that run as service account apps/admin-sa" in output
    assert json.loads(sarif.read_text("utf-8"))["runs"][0]["results"]
    code, output = _cli("k8s", str(path), "--fail-on", "high")
    assert code == 1


def test_api_federated_and_k8s_reports() -> None:
    from fastapi.testclient import TestClient

    from trustmesh.api.app import create_app

    client = TestClient(create_app())
    response = client.post("/federate/report", json={"exports": [AWS, K8S]})
    assert response.status_code == 200
    assert response.json()["bridges"]["irsa"] == 2
    assert client.post("/federate/report", json={"exports": []}).status_code == 422
    assert (
        client.post("/federate/report", json={"exports": [{"x": 1}]}).status_code == 422
    )
    assert client.post("/clouds/k8s/report", json=K8S).status_code == 200


def test_crosses_boundary() -> None:
    analysis = federate([AWS, K8S])
    inside = [
        p for p in analysis.result.escalation_paths if not crosses_boundary(p.edges)
    ]
    assert [p.source_id for p in inside] == [DEPLOYER]


def test_scenario_matches_golden() -> None:
    from trustmesh.reach.report import result_to_dict, scored_findings_to_dict

    analysis = federate([AWS, K8S])
    paths = json.loads((SCENARIO / "expected-paths.json").read_text("utf-8"))
    findings = json.loads((SCENARIO / "expected-findings.json").read_text("utf-8"))
    assert result_to_dict(analysis.result) == paths
    assert scored_findings_to_dict("eks-irsa-escalation", analysis.score()) == findings
