"""Edge-case hardening: degenerate inputs must never crash the pipeline.

Empty environments, environments with no identities or no resources, empty cloud
exports, and no-op edits should all flow through analysis, scoring, reporting,
remediation, tiling, SARIF, and drift detection without raising.
"""

from __future__ import annotations

from trustmesh.azure import parse_azure_export, score_azure
from trustmesh.cloud import build_cloud_report
from trustmesh.formats import findings_to_sarif
from trustmesh.gcp import parse_gcp_export, score_gcp
from trustmesh.graph import build_graph, to_graphology
from trustmesh.graph.incremental import rebuild_for_edit
from trustmesh.graph.tiling import escalation_priority_nodes, tile_graph
from trustmesh.ir.models import (
    Account,
    Environment,
    Identity,
    IdentityType,
    Resource,
    Sensitivity,
)
from trustmesh.monitor import detect_drift
from trustmesh.reach import analyze
from trustmesh.remediate import build_plan
from trustmesh.remediate.model import EditKind, PolicyEdit
from trustmesh.reporting import build_report
from trustmesh.risk import score_environment
from trustmesh.validate import reconcile_external_access, unused_permissions


def _empty() -> Environment:
    return Environment(environment_id="empty")


def test_empty_environment_flows_through_everything() -> None:
    env = _empty()
    graph = build_graph(env)
    assert graph.node_count == 0
    result = analyze(env)
    assert result.escalation_paths == []
    _, scored = score_environment(env)
    assert scored == []
    report = build_report(env)
    assert report["findings"] == []
    assert report["severity_counts"]["critical"] == 0
    plan = build_plan(env)
    assert plan.initial_paths == 0
    assert plan.final_paths == 0
    assert plan.reduction_pct == 0.0
    sarif = findings_to_sarif("empty", scored)
    assert sarif["runs"][0]["results"] == []
    tile = tile_graph(to_graphology(graph), limit=10)
    assert tile["meta"]["total_nodes"] == 0


def test_environment_with_only_a_resource() -> None:
    env = Environment(
        environment_id="res-only",
        accounts=[Account(account_id="111122223333")],
        resources=[
            Resource(
                arn="arn:aws:s3:::lonely",
                name="lonely",
                service="s3",
                resource_type="bucket",
                account="111122223333",
                sensitivity=Sensitivity.PII,
            )
        ],
    )
    result = analyze(env)
    assert result.escalation_paths == []
    # A sensitive resource with no reachable principal yields no access finding.
    assert result.sensitive_access == []
    assert build_report(env)["graph"]["nodes"]


def test_single_identity_no_policies() -> None:
    env = Environment(
        environment_id="solo",
        accounts=[Account(account_id="111122223333")],
        identities=[
            Identity(
                identity_id="arn:aws:iam::111122223333:user/solo",
                name="solo",
                type=IdentityType.USER,
                account="111122223333",
            )
        ],
    )
    _, scored = score_environment(env)
    assert scored == []
    assert build_plan(env).steps == []


def test_no_op_edit_leaves_graph_unchanged() -> None:
    env = Environment(environment_id="solo2")
    baseline = build_graph(env)
    # An edit referencing a policy that does not exist must not raise and must
    # produce an equivalent (empty) graph.
    edit = PolicyEdit(EditKind.REMOVE_STATEMENT, "nonexistent::policy", "ghost")
    rebuilt = rebuild_for_edit(baseline, env, edit)
    assert rebuilt.node_count == baseline.node_count


def test_tile_empty_graph() -> None:
    tile = tile_graph({"nodes": [], "edges": []}, limit=5)
    assert tile["nodes"] == []
    assert tile["meta"]["tiled"] is False


def test_priority_nodes_on_empty_result() -> None:
    assert escalation_priority_nodes(analyze(_empty())) == set()


def test_azure_empty_export() -> None:
    model = parse_azure_export({})
    assert model.subscription_id == "unknown"
    result, scored = score_azure({})
    assert result.escalation_paths == []
    assert scored == []


def test_azure_assignment_with_unknown_refs() -> None:
    export = {
        "subscription_id": "s1",
        "principals": [{"id": "p1", "name": "p1", "type": "User"}],
        "role_definitions": [],
        "role_assignments": [
            {"principal_id": "ghost", "role_definition_id": "none", "scope": "/"},
            {"principal_id": "p1", "role_definition_id": "missing", "scope": "/"},
        ],
    }
    _, scored = score_azure(export)
    assert scored == []


def test_validate_empty_inputs() -> None:
    env = _empty()
    rec = reconcile_external_access(env, {})
    assert rec.agreed == [] and rec.analyzer_only == []
    assert rec.agreement_rate == 1.0
    assert unused_permissions({}) == []


def test_detect_drift_on_empty_environments() -> None:
    alert = detect_drift(_empty(), _empty())
    assert not alert.has_new
    assert alert.resolved_path_ids == []
    assert alert.max_new_severity is None


def test_gcp_empty_export() -> None:
    model = parse_gcp_export({})
    assert model.project_id == "unknown"
    result, scored = score_gcp({})
    assert result.escalation_paths == []
    assert scored == []


def test_cloud_report_with_no_findings() -> None:
    # A GCP project with only a viewer: a valid report, zero findings, no-op
    # remediation.
    export = {
        "project_id": "p",
        "bindings": [{"role": "roles/viewer", "members": ["user:v@x.com"]}],
    }
    report = build_cloud_report("gcp", export)
    assert report["findings"] == []
    assert report["remediation"]["initial_paths"] == 0
    assert report["remediation"]["reduction_pct"] == 0.0
    assert report["graph"]["nodes"]
