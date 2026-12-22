"""Application-level report aggregator for the UI and API.

Assembles everything a client needs to render an environment in one payload: the
graphology graph, the scored and explained findings, sensitive-resource access,
the severity summary, the remediation plan with its measured before and
after, and the findings mapped to compliance controls. Keeping this in one place means the frontend and the ``/report`` endpoint
return the exact same shape, and the offline sample bundle is generated from it
too.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from trustmesh.graph.builder import build_graph
from trustmesh.graph.export import to_graphology
from trustmesh.ir.models import Environment
from trustmesh.reach.analyzer import admin_ids, analyze_graph
from trustmesh.reach.report import scored_findings_to_dict
from trustmesh.remediate import build_plan, to_json_patch
from trustmesh.remediate.apply import get_statement
from trustmesh.risk import score_paths, score_severity_counts
from trustmesh.suppress import Suppressions, apply
from trustmesh.usage.annotate import UsageAnalyzer

if TYPE_CHECKING:
    from trustmesh.usage.model import UsageIndex


def build_report(
    env: Environment,
    suppressions: Suppressions | None = None,
    usage: UsageIndex | None = None,
) -> dict[str, Any]:
    """Build the full analysis report bundle for an environment.

    With ``suppressions``, each accepted finding carries a ``suppressed`` entry
    (rule, owner, justification, expiry) and ``suppressed_count`` totals them. The
    findings stay in the list, so a reader can still see what was accepted.

    With ``usage``, findings carry their observed usage, every graph edge gets a
    ``usage`` attribute (exercised, used, unused or structural), and the report
    gains a ``usage`` summary of the window.
    """

    graph = build_graph(env)
    admins = admin_ids(env)
    result = analyze_graph(env, graph)
    analyzer = UsageAnalyzer(usage, env) if usage is not None else None
    scored = score_paths(graph, env, result, lambda node: node in admins, None, analyzer)
    plan = build_plan(env, usage=usage)

    findings = scored_findings_to_dict(env.environment_id, scored)["findings"]
    applied = apply(scored, suppressions)
    accepted = {s.path.fingerprint(): rule for s, rule in applied.suppressed}
    for finding in findings:
        rule = accepted.get(finding["fingerprint"])
        if rule is not None:
            finding["suppressed"] = rule.to_dict()
    graphology = to_graphology(graph)
    extra: dict[str, Any] = {}
    if analyzer is not None and usage is not None:
        statuses = analyzer.graph_status(list(graph.edges))
        for edge in graphology["edges"]:
            attrs = edge["attributes"]
            key = (edge["source"], edge["target"], attrs.get("verb"), attrs.get("action"))
            if key in statuses:
                attrs["usage"] = statuses[key]
        extra["usage"] = usage.summary()
    from trustmesh.compliance import with_compliance

    return with_compliance(
        {
            **_report_body(env, graphology, findings, scored, applied, result, plan),
            **extra,
        }
    )


def _report_body(
    env: Environment,
    graphology: dict[str, Any],
    findings: list[dict[str, Any]],
    scored: list[Any],
    applied: Any,
    result: Any,
    plan: Any,
) -> dict[str, Any]:
    return {
        "environment_id": env.environment_id,
        "name": env.name,
        "graph": graphology,
        "statements": _referenced_statements(env, graphology),
        "findings": findings,
        "severity_counts": score_severity_counts(scored),
        "suppressed_count": len(applied.suppressed),
        "sensitive_access": [
            {
                "source_id": access.source_id,
                "resource_arn": access.resource_arn,
                "sensitivity": access.sensitivity,
                "conditional": access.conditional,
            }
            for access in result.sensitive_access
        ],
        "remediation": {
            "initial_paths": plan.initial_paths,
            "final_paths": plan.final_paths,
            "reduction_pct": plan.reduction_pct,
            "edits": to_json_patch([step.edit for step in plan.steps]),
            "steps": [
                {
                    "edit": step.edit.describe(),
                    "rationale": step.rationale,
                    "paths_after": step.result.paths_after,
                    "paths_eliminated": step.result.paths_eliminated,
                }
                for step in plan.steps
            ],
        },
    }


def _referenced_statements(
    env: Environment, graphology: dict[str, Any]
) -> dict[str, Any]:
    """Collect the exact statement bodies that any graph edge cites.

    Keyed by ``"<policy_id>#<sid>"`` so the UI can show the offending policy JSON
    when an edge is clicked, without shipping the whole environment.
    """

    statements: dict[str, Any] = {}
    for edge in graphology["edges"]:
        for ref in edge["attributes"].get("granted_by", []):
            key = f"{ref['policy_id']}#{ref['sid']}"
            if key in statements:
                continue
            statement = get_statement(env, ref["policy_id"], ref["sid"])
            if statement is not None:
                statements[key] = statement.model_dump(mode="json", exclude_defaults=True)
    return statements
