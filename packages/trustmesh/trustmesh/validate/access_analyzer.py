"""Reconcile TrustMesh external-exposure findings with IAM Access Analyzer.

Access Analyzer is AWS's own service for finding resources shared outside the
account. Comparing its findings with TrustMesh's gives a credibility check: where
both agree, confidence is high; where only Access Analyzer flags a resource,
TrustMesh may be missing coverage; where only TrustMesh flags one, Access Analyzer
may not have been run against it or treats the sharing as intended.

Input is a parsed ``aws accessanalyzer list-findings`` export::

    {"findings": [
        {"resource": "arn:aws:iam::...:role/partner-access",
         "status": "ACTIVE", "resourceType": "AWS::IAM::Role"}
    ]}
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from trustmesh.graph.builder import build_graph
from trustmesh.ir.models import Environment


@dataclass(frozen=True)
class ExternalReconciliation:
    """How TrustMesh's and Access Analyzer's external findings line up."""

    agreed: list[str]
    analyzer_only: list[str]
    trustmesh_only: list[str]

    @property
    def agreement_rate(self) -> float:
        total = len(self.agreed) + len(self.analyzer_only) + len(self.trustmesh_only)
        return round(len(self.agreed) / total, 4) if total else 1.0


def trustmesh_external_exposures(env: Environment) -> set[str]:
    """ARNs TrustMesh considers externally exposed.

    Combines principals flagged externally assumable with any node reached by an
    edge originating from an external principal node (the cross-account and public
    edges the graph builder derives from trust and resource policies).
    """

    exposed = {
        identity.identity_id
        for identity in env.identities
        if identity.externally_assumable
    }
    graph = build_graph(env)
    for node_id, node in graph.nodes.items():
        if node.attrs.get("external") != "true":
            continue
        for edge in graph.out_edges(node_id):
            exposed.add(edge.dst)
    return exposed


def analyzer_external_resources(export: dict[str, Any]) -> set[str]:
    """The set of active externally-shared resources Access Analyzer reports."""

    resources: set[str] = set()
    for finding in export.get("findings", []):
        if str(finding.get("status", "ACTIVE")).upper() != "ACTIVE":
            continue
        resource = finding.get("resource")
        if resource:
            resources.add(str(resource))
    return resources


def reconcile_external_access(
    env: Environment, export: dict[str, Any]
) -> ExternalReconciliation:
    """Compare TrustMesh external exposures with Access Analyzer findings."""

    mine = trustmesh_external_exposures(env)
    theirs = analyzer_external_resources(export)
    return ExternalReconciliation(
        agreed=sorted(mine & theirs),
        analyzer_only=sorted(theirs - mine),
        trustmesh_only=sorted(mine - theirs),
    )
