"""Cross-cloud federation: one graph over AWS, Azure, GCP and Kubernetes.

Each source is analyzed by its own engine, and the graphs are merged. Node ids
are already distinct across clouds (AWS ARNs, ``serviceAccount:``/``user:``
GCP members, Azure object ids, ``k8s:<cluster>:`` cluster subjects), so the same
Google identity seen from two projects is one node. Bridge edges
(:mod:`trustmesh.federate.bridges`) then connect clusters to cloud identities,
and the shared reachability finds the paths that cross a boundary: a developer
who may create pods in a namespace whose service account can assume an AWS admin
role, for example. A node that is admin in any source is admin in the union.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from trustmesh.federate.bridges import (
    Bridges,
    aks_edges,
    gke_edges,
    iam_mapping_edges,
    irsa_edges,
    pod_identity_edges,
)
from trustmesh.graph.model import IdentityGraph
from trustmesh.ir.models import Environment, Identity
from trustmesh.reach.model import AnalysisResult
from trustmesh.reach.reachability import find_escalation_paths, find_sensitive_access
from trustmesh.risk.model import ScoredPath

CLOUD_KINDS = ("aws", "k8s", "azure", "gcp")


def detect_cloud(data: Any) -> str:
    """Which engine reads this export: ``aws``, ``k8s``, ``azure`` or ``gcp``."""

    if isinstance(data, Environment):
        return "aws"
    if isinstance(data, list):
        return "k8s"
    if not isinstance(data, dict):
        raise ValueError("an export must be a JSON object or list")
    if "identities" in data and "environment_id" in data:
        return "aws"
    if "role_assignments" in data or "subscription_id" in data:
        return "azure"
    if "bindings" in data or "project_id" in data:
        return "gcp"
    if "items" in data or "cluster" in data:
        return "k8s"
    raise ValueError(
        "unrecognized export: expected a TrustMesh environment, a kubectl List, "
        "or an Azure or GCP export"
    )


@dataclass
class FederatedAnalysis:
    env: Environment
    graph: IdentityGraph
    admin: set[str]
    result: AnalysisResult
    bridges: Bridges
    sources: list[str] = field(default_factory=list)

    def score(self) -> list[ScoredPath]:
        from trustmesh.risk.scoring import score_paths

        return score_paths(self.graph, self.env, self.result, self.admin.__contains__)


def _merge(target: IdentityGraph, source: IdentityGraph) -> None:
    for node_id, node in source.nodes.items():
        if node_id not in target.nodes:
            target.add_node(node)
    for edge in source.edges:
        target.add_edge(edge)


def _identities(target: dict[str, Identity], env: Environment) -> None:
    for identity in env.identities:
        target.setdefault(identity.identity_id, identity)


def federate(exports: list[Any]) -> FederatedAnalysis:
    """Analyze several exports (any clouds, at most one AWS environment) as one."""

    from trustmesh.azure.analyze import _ir_env as azure_env
    from trustmesh.azure.analyze import build_azure_graph
    from trustmesh.azure.rbac import parse_azure_export
    from trustmesh.gcp.analyze import _ir_env as gcp_env
    from trustmesh.gcp.analyze import build_gcp_graph
    from trustmesh.gcp.iam import parse_gcp_export
    from trustmesh.graph.builder import build_graph
    from trustmesh.k8s.analyze import build_k8s_graph
    from trustmesh.k8s.model import K8sModel, parse_k8s_export
    from trustmesh.reach.analyzer import admin_ids

    graph = IdentityGraph()
    admin: set[str] = set()
    identities: dict[str, Identity] = {}
    aws: Environment | None = None
    clusters: list[K8sModel] = []
    azure_exports: list[dict[str, Any]] = []
    gcp_exports: list[dict[str, Any]] = []
    sources: list[str] = []

    for data in exports:
        kind = detect_cloud(data)
        sources.append(kind)
        if kind == "aws":
            if aws is not None:
                raise ValueError("federate takes at most one AWS environment")
            aws = (
                data
                if isinstance(data, Environment)
                else Environment.model_validate(data)
            )
            _merge(graph, build_graph(aws))
            admin |= admin_ids(aws)
        elif kind == "k8s":
            model = parse_k8s_export(data)
            if any(c.cluster == model.cluster for c in clusters):
                raise ValueError(
                    f"two clusters are named {model.cluster!r}; set cluster.name"
                )
            k8s_graph, k8s_admin, k8s_env = build_k8s_graph(model)
            _merge(graph, k8s_graph)
            admin |= k8s_admin
            _identities(identities, k8s_env)
            clusters.append(model)
        elif kind == "azure":
            azure_model = parse_azure_export(data)
            azure_graph, azure_admin = build_azure_graph(azure_model)
            _merge(graph, azure_graph)
            admin |= azure_admin
            _identities(identities, azure_env(azure_model))
            azure_exports.append(data)
        else:
            gcp_model = parse_gcp_export(data)
            gcp_graph, gcp_admin = build_gcp_graph(gcp_model)
            _merge(graph, gcp_graph)
            admin |= gcp_admin
            _identities(identities, gcp_env(gcp_model))
            gcp_exports.append(data)

    bridges = Bridges()
    for model in clusters:
        if aws is not None:
            irsa_edges(model, aws, bridges)
            pod_identity_edges(model, aws, bridges)
            iam_mapping_edges(model, aws, graph, bridges)
        for export in gcp_exports:
            gke_edges(model, export, bridges)
        for export in azure_exports:
            aks_edges(model, export, bridges)
    # A bridge needs both ends in the graph; one from an admin adds no path.
    bridges.keep(
        lambda e: e.src in graph.nodes and e.dst in graph.nodes and e.src not in admin
    )
    for edge in bridges.edges:
        graph.add_edge(edge)

    if aws is not None:
        merged = [
            *aws.identities,
            *(
                i
                for k, i in identities.items()
                if k not in {a.identity_id for a in aws.identities}
            ),
        ]
        env = aws.model_copy(
            update={
                "environment_id": f"federated-{aws.environment_id}",
                "name": f"Federated: {aws.name}",
                "identities": merged,
            }
        )
    else:
        env = Environment(
            environment_id="federated",
            name="Federated environment",
            identities=list(identities.values()),
        )

    result = AnalysisResult(
        environment_id=env.environment_id,
        escalation_paths=find_escalation_paths(graph, admin.__contains__),
        sensitive_access=find_sensitive_access(graph, admin.__contains__),
    )
    return FederatedAnalysis(env, graph, admin, result, bridges, sources)


def build_federated_report(exports: list[Any]) -> dict[str, Any]:
    """The report payload (as ``build_cloud_report``) of a federated analysis.

    Each finding gains ``crosses_boundary``, graph nodes carry their ``cloud``
    (``aws`` unless the engine set one), and ``bridges`` counts the bridge edges.
    Remediation is per source (``trustmesh remediate``, ``/clouds/.../report``);
    here it lists the bridge grants a cross-boundary path relies on.
    """

    from trustmesh.graph.export import to_graphology
    from trustmesh.reach.report import scored_findings_to_dict
    from trustmesh.risk.scoring import score_severity_counts

    analysis = federate(exports)
    scored = analysis.score()
    findings = scored_findings_to_dict(analysis.env.environment_id, scored)["findings"]
    for finding, item in zip(findings, scored, strict=True):
        finding["crosses_boundary"] = crosses_boundary(item.path.edges)
    graph = to_graphology(analysis.graph)
    for node in graph.get("nodes", []):
        attributes = node.setdefault("attributes", {})
        attributes.setdefault("cloud", _cloud_of(str(node.get("key", ""))))
    for edge in graph.get("edges", []):
        action = str(edge.get("attributes", {}).get("action", ""))
        edge["attributes"]["bridge"] = _is_bridge_action(action)
    crossing = [item for item in scored if crosses_boundary(item.path.edges)]
    bridge_grants = sorted(
        {
            (ref.policy_id, ref.sid)
            for item in crossing
            for edge in item.path.edges
            if crosses_boundary([edge])
            for ref in edge.granted_by
        }
    )
    report: dict[str, Any] = {
        "environment_id": analysis.env.environment_id,
        "name": analysis.env.name,
        "cloud": "federated",
        "sources": analysis.sources,
        "graph": graph,
        "statements": {},
        "findings": findings,
        "severity_counts": score_severity_counts(scored),
        "sensitive_access": [
            {
                "source_id": access.source_id,
                "resource_arn": access.resource_arn,
                "sensitivity": access.sensitivity,
                "conditional": access.conditional,
            }
            for access in analysis.result.sensitive_access
        ],
        "bridges": dict(sorted(analysis.bridges.counts.items())),
        "remediation": {
            "initial_paths": len(scored),
            "final_paths": len(scored),
            "reduction_pct": 0.0,
            "edits": [
                {"op": "review-bridge", "policy_id": policy_id, "sid": sid}
                for policy_id, sid in bridge_grants
            ],
            "steps": [],
        },
    }
    from trustmesh.compliance import with_compliance

    return with_compliance(report)


_GCP_MEMBERS = ("serviceAccount:", "user:", "group:", "domain:", "principal", "allUsers")


def _cloud_of(node_id: str) -> str:
    if node_id.startswith("k8s:"):
        return "k8s"
    if node_id.startswith(("arn:", "external:")):
        return "aws"
    if node_id.startswith(_GCP_MEMBERS) or node_id == "allAuthenticatedUsers":
        return "gcp"
    return "azure"


def crosses_boundary(path_edges: list[Any] | tuple[Any, ...]) -> bool:
    """Whether a path uses a bridge edge (it moves between a cluster and a cloud)."""

    return any(_is_bridge_action(e.action) for e in path_edges)


def _is_bridge_action(action: str) -> bool:
    from trustmesh.federate.bridges import (
        AKS_ACTION,
        GKE_ACTION,
        IAM_MAPPING,
        POD_IDENTITY,
        WEB_IDENTITY,
    )

    return action in {
        WEB_IDENTITY,
        POD_IDENTITY,
        IAM_MAPPING,
        GKE_ACTION,
        AKS_ACTION,
    } or action.startswith("eks:CreateAccessEntry")


__all__ = [
    "CLOUD_KINDS",
    "Bridges",
    "FederatedAnalysis",
    "build_federated_report",
    "crosses_boundary",
    "detect_cloud",
    "federate",
]
