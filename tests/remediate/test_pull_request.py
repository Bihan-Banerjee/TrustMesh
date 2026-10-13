"""Remediation pull-request artifacts."""

from __future__ import annotations

import json

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.remediate import build_plan, build_pr_artifacts
from trustmesh.remediate.pull_request import suggested_branch


def test_pr_artifacts_are_complete() -> None:
    env = build_starter_org()
    plan = build_plan(env)
    artifacts = build_pr_artifacts(env, plan)

    assert set(artifacts) == {
        "PR_BODY.md",
        "remediation.diff",
        "remediation.json",
        "branch.txt",
    }

    body = artifacts["PR_BODY.md"]
    assert "Remediate privilege-escalation paths in starter-org" in body
    assert f"{plan.reduction_pct}% reduction" in body
    assert "| # | Edit | Paths after | Eliminated |" in body
    assert "```diff" in body

    # The machine patch round-trips and has one op per plan step.
    patch = json.loads(artifacts["remediation.json"])
    assert len(patch) == len(plan.steps)
    assert all("op" in op and "policy_id" in op for op in patch)

    assert artifacts["remediation.diff"].strip()
    assert artifacts["branch.txt"].strip() == "trustmesh/remediate-starter-org"


def test_suggested_branch_is_slugged() -> None:
    plan = build_plan(build_starter_org())
    assert suggested_branch(plan).startswith("trustmesh/remediate-")
    assert " " not in suggested_branch(plan)
