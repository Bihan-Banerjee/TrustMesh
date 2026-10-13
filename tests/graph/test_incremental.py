"""Conformance: incremental rebuild must match a full rebuild for every edit.

This is the safety net for the fast what-if path. For each scenario and a generated
environment, every recommended edit is applied and the incrementally rebuilt graph
is required to produce exactly the same escalation and sensitive-access findings as
rebuilding the graph from scratch.
"""

from __future__ import annotations

import pytest

from trustmesh.graph.builder import build_graph
from trustmesh.graph.incremental import rebuild_for_edit
from trustmesh.ingest.generator import generate_environment
from trustmesh.ingest.scenarios import BUILDERS, build_starter_org
from trustmesh.ir.models import Environment
from trustmesh.reach.analyzer import analyze_graph
from trustmesh.remediate.apply import apply_edits
from trustmesh.remediate.model import EditKind, PolicyEdit
from trustmesh.remediate.recommend import recommend
from trustmesh.risk import score_environment


def _fingerprint(env: Environment, graph) -> tuple[frozenset, frozenset]:  # type: ignore[no-untyped-def]
    result = analyze_graph(env, graph)
    escalations = frozenset(p.signature() for p in result.escalation_paths)
    sensitive = frozenset(
        (a.source_id, a.resource_arn, a.conditional) for a in result.sensitive_access
    )
    return escalations, sensitive


def _check_edit(env: Environment, edit: PolicyEdit) -> None:
    baseline_graph = build_graph(env)
    edited = apply_edits(env, [edit])
    incremental = rebuild_for_edit(baseline_graph, edited, edit)
    full = build_graph(edited)
    assert _fingerprint(edited, incremental) == _fingerprint(edited, full), (
        edit.describe()
    )


@pytest.mark.parametrize("name", sorted(BUILDERS))
def test_incremental_matches_full_for_every_recommended_edit(name: str) -> None:
    env = BUILDERS[name]()
    _, scored = score_environment(env)
    recommendations = recommend(env, scored)
    seen: set[tuple[str, str, str, str | None]] = set()
    for rec in recommendations:
        key = (rec.edit.kind.value, rec.edit.policy_id, rec.edit.sid, rec.edit.action)
        if key in seen:
            continue
        seen.add(key)
        _check_edit(env, rec.edit)


def test_incremental_covers_each_edit_kind() -> None:
    env = build_starter_org()
    alice_inline = "arn:aws:iam::111122223333:user/alice::self-service-iam"
    ci_policy = "arn:aws:iam::111122223333:policy/ci-deployer-permissions"
    admin_trust = "arn:aws:iam::111122223333:role/admin::trust"
    data_lake_policy = "arn:aws:s3:::acme-data-lake::resource-policy"

    edits = [
        # identity inline edit
        PolicyEdit(EditKind.REMOVE_STATEMENT, alice_inline, "SelfAttach"),
        # identity managed-policy action edit
        PolicyEdit(
            EditKind.REMOVE_ACTION, ci_policy, "PassAdminRole", action="iam:PassRole"
        ),
        # trust policy edit
        PolicyEdit(EditKind.REMOVE_STATEMENT, admin_trust, "AllowCiAssume"),
        # resource policy edit
        PolicyEdit(EditKind.REMOVE_STATEMENT, data_lake_policy, "AccountWideS3"),
    ]
    for edit in edits:
        _check_edit(env, edit)


def test_incremental_matches_full_on_generated_env() -> None:
    env = generate_environment(400, seed=5)
    _, scored = score_environment(env)
    recommendations = recommend(env, scored)
    # A handful of edits is enough to exercise the incremental path at scale.
    for rec in recommendations[:10]:
        _check_edit(env, rec.edit)
