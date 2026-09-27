"""Tests for the what-if simulator and the greedy remediation plan."""

from __future__ import annotations

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.remediate import build_plan, recommend, simulate
from trustmesh.remediate.model import EditKind, PolicyEdit
from trustmesh.risk import score_environment

ALICE_INLINE = "arn:aws:iam::111122223333:user/alice::self-service-iam"


def test_simulate_removing_self_attach_reduces_paths() -> None:
    env = build_starter_org()
    edit = PolicyEdit(
        EditKind.REMOVE_ACTION, ALICE_INLINE, "SelfAttach", action="iam:AttachUserPolicy"
    )
    result = simulate(env, [edit])
    assert result.paths_after < result.paths_before
    assert result.paths_eliminated >= 1
    # The self-escalation signature is gone.
    assert any(
        "can-attach-policy-to" in "".join(sig) for sig in result.eliminated_signatures
    )


def test_plan_eliminates_all_escalation_paths() -> None:
    env = build_starter_org()
    plan = build_plan(env)
    assert plan.initial_paths == 5
    assert plan.final_paths == 0
    assert plan.reduction_pct == 100.0
    assert plan.steps


def test_plan_steps_are_monotonic() -> None:
    env = build_starter_org()
    plan = build_plan(env)
    afters = [step.result.paths_after for step in plan.steps]
    assert afters == sorted(afters, reverse=True)
    assert all(afters[i] < plan.initial_paths for i in range(len(afters)))


def test_recommendations_target_the_enabling_statements() -> None:
    env = build_starter_org()
    _, scored = score_environment(env)
    recommendations = recommend(env, scored)
    targeted_sids = {rec.edit.sid for rec in recommendations}
    # The self-attach, the PassRole grant, and a trust statement should all be
    # among the recommended targets.
    assert "SelfAttach" in targeted_sids
    assert "PassAdminRole" in targeted_sids
    assert any(sid in targeted_sids for sid in ("AllowCiAssume", "AllowAliceAssume"))


def test_simulate_is_non_destructive() -> None:
    env = build_starter_org()
    before, _ = score_environment(env)
    simulate(env, [PolicyEdit(EditKind.REMOVE_STATEMENT, ALICE_INLINE, "SelfAttach")])
    after, _ = score_environment(env)
    # The original environment is unchanged, so re-analysis is identical.
    assert len(before.escalation_paths) == len(after.escalation_paths)
