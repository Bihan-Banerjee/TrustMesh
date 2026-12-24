"""Edge cases of the remediation model, edits, diffs and recommender."""

from __future__ import annotations

import datetime as dt
import importlib
from types import SimpleNamespace

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.ir.edges import EdgeVerb, PermissionEdge, StatementRef
from trustmesh.reach.model import EscalationKind, EscalationPath
from trustmesh.remediate import apply, diff
from trustmesh.remediate.model import EditKind, PolicyEdit, SimulationResult
from trustmesh.suppress import Suppression, _date, parse

# trustmesh.remediate re-exports a function named `recommend`.
recommend = importlib.import_module("trustmesh.remediate.recommend")


def _a_policy() -> tuple[object, str, str]:
    env = build_starter_org()
    policy_id, policy = next(iter(env.policies.items()))
    return env, policy_id, policy.statements[0].sid


def test_unknown_policies_and_statements_change_nothing() -> None:
    env, policy_id, sid = _a_policy()
    identity = env.identities[0]  # type: ignore[attr-defined]
    assert (
        apply.resolve_statements(env, f"{identity.identity_id}::no-such-inline") is None
    )  # type: ignore[arg-type]
    assert apply.resolve_statements(env, "arn:aws:iam::1:user/ghost::inline") is None  # type: ignore[arg-type]
    assert apply.get_statement(env, "no-such-policy", sid) is None  # type: ignore[arg-type]
    assert not apply.apply_edit(
        env, PolicyEdit(EditKind.REMOVE_ACTION, "no-such-policy", sid)
    )  # type: ignore[arg-type]
    assert not apply.apply_edit(
        env, PolicyEdit(EditKind.REMOVE_ACTION, policy_id, "no-such-sid", action="x")
    )  # type: ignore[arg-type]
    # A REMOVE_ACTION without an action has nothing to remove.
    assert not apply.apply_edit(env, PolicyEdit(EditKind.REMOVE_ACTION, policy_id, sid))  # type: ignore[arg-type]


def test_scoping_edits_describe_and_serialize_their_resources() -> None:
    edit = PolicyEdit(EditKind.SCOPE_RESOURCE, "p", "S1", resources=("arn:aws:s3:::b",))
    assert edit.describe() == "scope statement Sid S1 in p to [arn:aws:s3:::b]"
    assert diff.to_json_patch([edit])[0]["resources"] == ["arn:aws:s3:::b"]


def test_reduction_percentages() -> None:
    def result(before: int, after: int) -> SimulationResult:
        return SimulationResult((), before, after, (), 0, 0, 0, 0)

    assert result(0, 0).reduction_pct == 0.0
    assert result(3, 1).reduction_pct == 66.7


def _path(*edges: PermissionEdge) -> EscalationPath:
    return EscalationPath("a", "b", EscalationKind.REACH_ADMIN, edges, ("T1",))


def test_paths_without_provenance_get_no_recommendation() -> None:
    env = build_starter_org()
    bare = PermissionEdge(
        src="a", dst="b", verb=EdgeVerb.CAN_ASSUME, action="sts:AssumeRole"
    )
    item = SimpleNamespace(path=_path(bare))
    assert recommend._best_statement(item, {}, None) is None  # type: ignore[arg-type]
    assert recommend.recommend(env, [item]) == []  # type: ignore[list-item]


def test_edits_for_missing_statements_and_unmatched_actions() -> None:
    env, policy_id, sid = _a_policy()
    edge = PermissionEdge(
        src="a",
        dst="b",
        verb=EdgeVerb.CAN_ASSUME,
        action="iam:CreateAccessKey+iam:Other",
        granted_by=[StatementRef(policy_id=policy_id, sid=sid, kind="identity")],
    )
    missing = recommend._edit_for(env, policy_id, "no-such-sid", edge)  # type: ignore[arg-type]
    assert missing.kind is EditKind.REMOVE_STATEMENT
    assert recommend._enabling_action(["s3:GetObject"], edge) is None


def test_usage_notes_say_nothing_for_structural_edges() -> None:
    from trustmesh.usage.annotate import EdgeStatus

    status = SimpleNamespace(status=EdgeStatus.STRUCTURAL)
    usage = SimpleNamespace(index=SimpleNamespace(window_start=None, window_end=None))
    assert recommend._usage_note(status, usage) == ""  # type: ignore[arg-type]


# -- suppressions -------------------------------------------------------------------


def test_suppression_descriptions_targets_and_dates() -> None:
    later = dt.date(2099, 1, 1)
    by_fingerprint = Suppression("why", "me", later, fingerprint="abc")
    assert by_fingerprint.describe() == "fingerprint abc"
    rule = Suppression("why", "me", later, match=(("target", "*admin*"),))
    path = SimpleNamespace(
        source_id="a", target_id="arn:aws:iam::1:role/dev", technique_ids=()
    )
    assert not rule.matches(path)  # type: ignore[arg-type]
    assert _date(dt.datetime(2027, 3, 31, 12, 0), "x") == dt.date(2027, 3, 31)
    assert parse({"version": 1, "suppressions": None}).rules == []


def test_edits_that_remove_no_path_alone_are_not_applied() -> None:
    from trustmesh.remediate import build_plan

    env = build_starter_org()
    # Every customer policy gets an identical twin attached to the same
    # principals, so removing one copy of a grant leaves the path in place.
    twins = {}
    for policy_id, policy in env.policies.items():
        twin = policy.model_copy(deep=True, update={"policy_id": policy_id + "-twin"})
        for index, statement in enumerate(twin.statements):
            statement.sid = f"{statement.sid or index}Twin"
        twins[policy_id + "-twin"] = twin
    env.policies.update(twins)
    for identity in env.identities:
        identity.attached_policy_ids = [
            *identity.attached_policy_ids,
            *(policy_id + "-twin" for policy_id in identity.attached_policy_ids),
        ]
    plan = build_plan(env)
    edited = {step.edit.policy_id for step in plan.steps}
    assert plan.final_paths > 0
    assert "arn:aws:iam::111122223333:policy/ci-deployer-permissions" not in edited
