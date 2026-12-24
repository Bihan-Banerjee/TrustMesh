"""Branches of the narration layer and the optional LLM narrator.

The narrator is tested against a fake ``anthropic`` module, so no request is
ever sent.
"""

from __future__ import annotations

import sys
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.ir.edges import EdgeVerb, PermissionEdge, StatementRef
from trustmesh.narrative import explain, llm
from trustmesh.policy.evaluator import Decision, DecisionEffect
from trustmesh.reach.model import EscalationKind, EscalationPath
from trustmesh.reporting import build_report

REF = StatementRef(policy_id="p", sid="S1", kind="identity")


def _edge(
    verb: EdgeVerb, action: str, *, refs: tuple[StatementRef, ...] = (REF,)
) -> PermissionEdge:
    return PermissionEdge(
        src="a", dst="b", verb=verb, action=action, granted_by=list(refs)
    )


def test_conditional_paths_and_decisions_say_so() -> None:
    env = build_starter_org()
    path = EscalationPath(
        source_id="a",
        target_id="b",
        kind=EscalationKind.REACH_ADMIN,
        edges=(_edge(EdgeVerb.CAN_ASSUME, "sts:AssumeRole"),),
        conditional=True,
    )
    assert "reduced confidence" in explain.narrate_path(env, path)
    who = env.identities[0]
    allowed = Decision(DecisionEffect.ALLOWED, allow_refs=(REF,), conditional=True)
    assert "an unproven condition" in explain.narrate_decision(
        env, who, "s3:GetObject", "arn", allowed
    )
    gated = Decision(
        DecisionEffect.ALLOWED,
        allow_refs=(REF,),
        conditional=True,
        unproven_conditions=("aws:SourceIp",),
    )
    assert "aws:SourceIp" in explain.narrate_decision(
        env, who, "s3:GetObject", "arn", gated
    )
    denied = Decision(DecisionEffect.EXPLICIT_DENY, deny_refs=(REF,))
    text = explain.narrate_decision(env, who, "s3:GetObject", "arn", denied)
    assert "explicitly DENIED" in text
    assert "S1" in text


@pytest.mark.parametrize(
    ("verb", "action", "phrase"),
    [
        (EdgeVerb.CAN_ASSUME, "k8s:impersonate users", "impersonate b"),
        (EdgeVerb.CAN_ASSUME, "k8s:bind clusterroles", "bind an admin ClusterRole"),
        (EdgeVerb.CAN_ASSUME, "k8s:escalate clusterroles", "add wildcard rules"),
        (EdgeVerb.CAN_CREATE_CREDENTIAL, "iam:CreateAccessKey", "mint new credentials"),
        (EdgeVerb.CAN_ACCESS, "s3:GetObject", "access b via s3:GetObject"),
        (EdgeVerb.CAN_PASS_ROLE, "iam:PassRole", "can-pass-role b via iam:PassRole"),
    ],
)
def test_every_edge_has_a_phrase(verb: EdgeVerb, action: str, phrase: str) -> None:
    assert phrase in explain._describe_edge(_edge(verb, action), {})


def test_edges_without_provenance_name_their_action() -> None:
    assert explain._provenance(_edge(EdgeVerb.CAN_ASSUME, "sts:AssumeRole", refs=())) == (
        "action sts:AssumeRole"
    )


# -- the LLM narrator ---------------------------------------------------------------


def _fake_sdk(monkeypatch: pytest.MonkeyPatch, outcome: Any) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    class Messages:
        def create(self, **kwargs: Any) -> Any:
            seen.update(kwargs)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

    class Anthropic:
        def __init__(self) -> None:
            self.messages = Messages()

    monkeypatch.setitem(sys.modules, "anthropic", ModuleType("anthropic"))
    sys.modules["anthropic"].Anthropic = Anthropic  # type: ignore[attr-defined]
    return seen


def _response(stop_reason: str, *blocks: Any) -> Any:
    return SimpleNamespace(stop_reason=stop_reason, content=list(blocks))


def _text(value: str) -> Any:
    return SimpleNamespace(type="text", text=value)


@pytest.fixture
def report() -> dict[str, Any]:
    return build_report(build_starter_org())


def test_the_narrator_uses_the_model_text(
    monkeypatch: pytest.MonkeyPatch, report: dict[str, Any]
) -> None:
    seen = _fake_sdk(
        monkeypatch,
        _response(
            "end_turn", SimpleNamespace(type="thinking", thinking=""), _text(" Summary. ")
        ),
    )
    assert llm.generate_stakeholder_report(report, use_llm=True, model="m") == "Summary."
    assert seen["model"] == "m"
    assert seen["max_tokens"] == 16000
    assert "only these facts" in seen["messages"][0]["content"]


@pytest.mark.parametrize(
    ("outcome", "marker"),
    [
        (RuntimeError("no credentials"), "LLM unavailable"),
        (_response("refusal"), "LLM refused"),
        (_response("max_tokens", _text("cut off mid")), "truncated"),
    ],
)
def test_the_narrator_falls_back_to_the_template(
    monkeypatch: pytest.MonkeyPatch, report: dict[str, Any], outcome: Any, marker: str
) -> None:
    _fake_sdk(monkeypatch, outcome)
    text = llm.generate_stakeholder_report(report, use_llm=True)
    assert text.startswith("# Privilege-escalation summary")
    assert marker in text


def test_an_empty_answer_uses_the_template(
    monkeypatch: pytest.MonkeyPatch, report: dict[str, Any]
) -> None:
    _fake_sdk(monkeypatch, _response("end_turn", _text("   ")))
    text = llm.generate_stakeholder_report(report, use_llm=True)
    assert text == llm._template_report(report, llm.build_grounded_facts(report))


def test_the_narrator_needs_the_sdk(
    monkeypatch: pytest.MonkeyPatch, report: dict[str, Any]
) -> None:
    monkeypatch.setitem(sys.modules, "anthropic", None)
    assert "SDK not installed" in llm.generate_stakeholder_report(report, use_llm=True)


def test_reports_without_counts_or_remediation() -> None:
    bare = {"environment_id": "e", "findings": []}
    facts = llm.build_grounded_facts(bare)
    assert "Findings by severity" not in facts
    assert "Remediation" not in facts
    assert "## Remediation" not in llm._template_report(bare, facts)


def test_explain_helpers_cover_every_shape() -> None:
    assert explain._account_of("not-an-arn") == ""
    k8s = PermissionEdge(
        src="a",
        dst="b",
        verb=EdgeVerb.CAN_ASSUME,
        action="eks:map-iam-identity",
        granted_by=[
            StatementRef(policy_id="k8s:c:aws-auth", sid="arn", kind="k8s-rbac"),
            StatementRef(policy_id="k8s:c:crb/x", sid="edit#rule-0", kind="k8s-rbac"),
            REF,
        ],
    )
    text = explain._describe_edge(k8s, {})
    assert "authenticate to the cluster as b" in text
    assert "aws-auth ConfigMap" in text
    assert "k8s:c:crb/x granting edit rule-0" in text
    assert "statement Sid S1" in text
    run = explain._describe_edge(_edge(EdgeVerb.CAN_RUN_AS, "k8s:create deployments"), {})
    assert run.startswith("create deployments that run as service account b")
    rewrite = explain._describe_edge(
        _edge(EdgeVerb.CAN_MODIFY_POLICY_OF, "iam:UpdateAssumeRolePolicy"), {}
    )
    assert rewrite.startswith("rewrite the trust policy of role b")
    assert explain._refs(()) == "an implicit grant"
