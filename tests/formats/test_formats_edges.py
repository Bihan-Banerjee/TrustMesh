"""Exports of findings without accounts, providers or controls, and the GitHub,
reporting and run-store branches the main tests do not reach."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests.github.fake import FakeGitHub
from trustmesh.formats.asff import to_asff
from trustmesh.formats.export import _FindingPath, _mark_suppressed
from trustmesh.formats.ocsf import to_ocsf
from trustmesh.formats.tabular import to_csv, to_markdown
from trustmesh.github import GitHubClient, patch_policy_document, upsert_comment
from trustmesh.github.pr import _as_list, _indent
from trustmesh.remediate.model import EditKind, PolicyEdit
from trustmesh.suppress import Suppression, Suppressions

TOKEN = "test-token-not-real"


def _bare(cloud: str) -> dict[str, Any]:
    """One finding on nodes with no account, in ``cloud``, mapped to no control."""

    return {
        "environment_id": "bare",
        "cloud": cloud,
        "graph": {
            "nodes": [{"key": "a", "attributes": {}}, {"key": "b", "attributes": {}}]
        },
        "findings": [
            {
                "id": "tm-bare",
                "fingerprint": "fp-bare",
                "source_id": "a",
                "target_id": "b",
                "severity": "low",
                "technique_ids": ["NOT-A-TECHNIQUE"],
                "narrative": "a reaches b",
            }
        ],
    }


@pytest.mark.parametrize("cloud", ["gcp", "nowhere"])
def test_findings_without_accounts_providers_or_controls(cloud: str) -> None:
    report = _bare(cloud)
    (event,) = to_ocsf(report)
    assert all("owner" not in r for r in event["resources"])
    assert ("cloud" in event) is (cloud == "gcp")
    if cloud == "gcp":
        assert "account" not in event["cloud"]
    (record,) = to_asff(report, account_id="111122223333", region="us-east-1")
    if cloud == "nowhere":  # no framework maps an unknown cloud's findings
        assert "Compliance" not in record
        assert "Related controls" not in to_markdown(report)
    assert "tm-bare" in to_csv(report)


def test_suppressions_by_fingerprint_and_id_and_already_suppressed() -> None:
    later = date(2099, 1, 1)
    report = _bare("aws")
    path = _FindingPath(report["findings"][0])
    assert path.finding_id() == "tm-bare" and path.fingerprint() == "fp-bare"
    by_fp = Suppressions([Suppression("ok", "me", later, fingerprint="fp-bare")])
    assert _mark_suppressed(report, by_fp)["findings"][0]["suppressed"]
    by_id = Suppressions([Suppression("ok", "me", later, finding_id="tm-bare")])
    fresh = _bare("aws")
    assert _mark_suppressed(fresh, by_id)["findings"][0]["suppressed"]
    marked = {"already": True}
    fresh["findings"][0]["suppressed"] = marked
    assert _mark_suppressed(fresh, by_fp)["findings"][0]["suppressed"] is marked


# -- GitHub -----------------------------------------------------------------------


def test_policy_patching_edges() -> None:
    assert _indent('{\n"Version": 1,\n    "Statement": []\n}') == 4
    assert _as_list(None) == []
    text, missed = patch_policy_document(
        '{"Version": "2012-10-17"}', [PolicyEdit(EditKind.REMOVE_STATEMENT, "p", "S1")]
    )
    assert missed and json.loads(text)["Statement"] == []
    doc = json.dumps({"Statement": [{"Sid": "S1", "Action": ["a", "b"]}]})
    _, missed = patch_policy_document(
        doc, [PolicyEdit(EditKind.REMOVE_ACTION, "p", "S1")]
    )
    assert len(missed) == 1  # a remove-action edit with no action matches nothing


def test_comment_found_on_a_full_page() -> None:
    marker = "<!-- trustmesh -->"
    comments = [{"id": i, "body": "noise"} for i in range(99)]
    comments.append({"id": 99, "body": f"{marker}\nold"})
    fake = FakeGitHub(comments=comments)
    client = GitHubClient(TOKEN, "https://api.example.test", transport=fake.transport())
    with client:
        assert upsert_comment(client, "acme/infra", 5, "new", marker=marker) == "updated"
    assert ("PATCH", "/repos/acme/infra/issues/comments/99") in fake.writes()


def test_empty_tokens_and_empty_responses() -> None:
    assert GitHubClient("", dry_run=True).token is None
    empty = httpx.Response(200, content=b"")
    assert GitHubClient._result("GET", "/x", empty) is None


def test_unpatchable_policy_files_are_not_rewritten(tmp_path: Path) -> None:
    from trustmesh.github.remediation import remediation_change
    from trustmesh.ingest.scenarios import build_starter_org
    from trustmesh.remediate import build_plan

    env = build_starter_org()
    plan = build_plan(env)
    (tmp_path / "trust.json").write_text(json.dumps({"Statement": []}), "utf-8")
    mapping = {step.edit.policy_id: "trust.json" for step in plan.steps}
    change = remediation_change(env, plan, policy_map=mapping, root=tmp_path)
    assert "trust.json" not in change.files and not change.in_place and change.unmatched


def test_empty_diffs_are_left_out_of_the_pr_body() -> None:
    from trustmesh.ingest.scenarios import build_starter_org
    from trustmesh.remediate import build_plan, pull_request

    env = build_starter_org()
    plan = build_plan(env)
    original = pull_request.to_unified_diff
    try:
        pull_request.to_unified_diff = lambda env, edit: ""  # type: ignore[assignment]
        body = pull_request.build_pr_body(env, plan)
    finally:
        pull_request.to_unified_diff = original  # type: ignore[assignment]
    assert "```diff\n```" in body


def test_reports_tolerate_edges_without_usage_and_unknown_statements(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from trustmesh.ingest.scenarios import build_starter_org
    from trustmesh.reporting import _referenced_statements, build_report
    from trustmesh.usage import UsageAnalyzer, UsageIndex

    monkeypatch.setattr(UsageAnalyzer, "graph_status", lambda self, edges: {})
    report = build_report(build_starter_org(), usage=UsageIndex().finalize())
    assert all("usage" not in e["attributes"] for e in report["graph"]["edges"])
    graphology = {
        "edges": [{"attributes": {"granted_by": [{"policy_id": "ghost", "sid": "S"}]}}]
    }
    assert _referenced_statements(build_starter_org(), graphology) == {}
