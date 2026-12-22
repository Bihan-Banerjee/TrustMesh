"""Edge statuses, chain detection, and the usage index document."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tests.usage import trail
from trustmesh.ingest.fixture import load_environment
from trustmesh.ir.edges import EdgeVerb, PermissionEdge
from trustmesh.ir.models import Environment
from trustmesh.reach.model import EscalationKind, EscalationPath
from trustmesh.risk import score_environment
from trustmesh.usage import (
    EdgeStatus,
    Resolver,
    UsageAnalyzer,
    UsageEvent,
    UsageIndex,
    build_index,
)
from trustmesh.usage.model import parse_time
from trustmesh.usage.resolve import parse_iam_arn
from trustmesh.validate.last_accessed import usage_from_access_advisor

STARTER = (
    Path(__file__).resolve().parents[2] / "scenarios" / "starter-org" / "environment.json"
)


@pytest.fixture(scope="module")
def env() -> Environment:
    return load_environment(STARTER)


@pytest.fixture(scope="module")
def index(env: Environment) -> UsageIndex:
    return build_index(trail.records(), env=env)


def _usage_by_signature(env: Environment, index: UsageIndex) -> dict[str, str]:
    _, scored = score_environment(env, usage=index)
    return {
        " ; ".join(s.path.signature()): s.usage.label()
        for s in scored
        if s.usage is not None
    }


def test_path_labels(env: Environment, index: UsageIndex) -> None:
    labels = _usage_by_signature(env, index)
    chain = (
        f"{trail.ALICE}|can-assume|{trail.DEPLOYER}|sts:AssumeRole ; "
        f"{trail.DEPLOYER}|can-assume|{trail.ADMIN}|sts:AssumeRole"
    )
    assert labels[chain] == "exercised"
    passrole = (
        f"{trail.DEPLOYER}|can-run-as|{trail.ADMIN}|iam:PassRole+lambda:CreateFunction"
    )
    assert labels[passrole] == "1/1 used"
    self_attach = f"{trail.ALICE}|can-attach-policy-to|{trail.ALICE}|iam:AttachUserPolicy"
    assert labels[self_attach] == "unused"


def test_cross_account_assume_role_exercises_the_partner_path(env: Environment) -> None:
    partner = "arn:aws:iam::111122223333:role/partner-access"
    record = trail.assume(
        0, {"type": "AWSAccount", "accountId": "999988887777"}, partner, "p"
    )
    index = build_index([record], env=env)
    assert [e.principal for e in index.events] == ["arn:aws:iam::999988887777:root"]
    labels = _usage_by_signature(env, index)
    assert labels[
        f"arn:aws:iam::999988887777:root|can-assume|{partner}|sts:AssumeRole"
    ] == ("exercised")


def test_exercised_path_keeps_its_evidence(env: Environment, index: UsageIndex) -> None:
    _, scored = score_environment(env, usage=index)
    chain = next(
        s
        for s in scored
        if s.usage is not None and s.usage.exercised and s.path.source_id == trail.ALICE
    )
    assert chain.usage is not None
    assert [e.action for e in chain.usage.evidence] == [
        "sts:AssumeRole",
        "sts:AssumeRole",
    ]
    assert chain.usage.factor == 1.0
    payload = chain.usage.to_dict()
    assert payload["evidence"][1]["source_identity"] == "alice"
    assert payload["edges"][0]["status"] == "exercised"


def test_usage_raises_scores_but_never_lowers_them(
    env: Environment, index: UsageIndex
) -> None:
    _, plain = score_environment(env)
    _, used = score_environment(env, usage=index)
    before = {s.path.signature(): s.risk_score for s in plain}
    for item in used:
        assert item.static_score == before[item.path.signature()]
        assert item.risk_score >= item.static_score
        if item.usage is not None and item.usage.exercised and item.static_score < 100:
            assert item.risk_score > item.static_score


def _edge(src: str, dst: str, verb: EdgeVerb, action: str) -> PermissionEdge:
    return PermissionEdge(src=src, dst=dst, verb=verb, action=action)


def _event(minutes: int, principal: str, action: str, **kw: object) -> UsageEvent:
    return UsageEvent(
        time=trail.T0 + timedelta(minutes=minutes),
        principal=principal,
        action=action,
        **kw,  # type: ignore[arg-type]
    )


def _two_hop() -> EscalationPath:
    return EscalationPath(
        source_id=trail.ALICE,
        target_id=trail.ADMIN,
        kind=EscalationKind.REACH_ADMIN,
        edges=(
            _edge(trail.ALICE, trail.DEPLOYER, EdgeVerb.CAN_ASSUME, "sts:AssumeRole"),
            _edge(trail.DEPLOYER, trail.ADMIN, EdgeVerb.CAN_ASSUME, "sts:AssumeRole"),
        ),
    )


def test_chain_needs_order_window_and_session(env: Environment) -> None:
    hop1 = _event(
        0, trail.ALICE, "sts:AssumeRole", target=trail.DEPLOYER, new_session="sess-a"
    )
    in_session = _event(
        5, trail.DEPLOYER, "sts:AssumeRole", target=trail.ADMIN, session="sess-a"
    )
    other_session = _event(
        5, trail.DEPLOYER, "sts:AssumeRole", target=trail.ADMIN, session="sess-b"
    )
    before = _event(
        -5, trail.DEPLOYER, "sts:AssumeRole", target=trail.ADMIN, session="sess-a"
    )
    late = _event(
        60 * 30, trail.DEPLOYER, "sts:AssumeRole", target=trail.ADMIN, session="sess-a"
    )

    def exercised(*events: UsageEvent, window: timedelta | None = None) -> bool:
        analyzer = UsageAnalyzer(
            UsageIndex(events=list(events)).finalize(),
            env,
            **({"chain_window": window} if window else {}),
        )
        return analyzer.path(_two_hop()).exercised

    assert exercised(hop1, in_session)
    assert not exercised(hop1, other_session)
    assert not exercised(hop1, before)
    assert not exercised(hop1, late)
    assert exercised(hop1, late, window=timedelta(days=2))
    assert not exercised(in_session)


def test_edge_status_without_a_matching_target(env: Environment) -> None:
    analyzer = UsageAnalyzer(
        UsageIndex(
            events=[
                _event(
                    0, trail.DEPLOYER, "sts:AssumeRole", target="arn:aws:iam::1:role/x"
                )
            ]
        ).finalize(),
        env,
    )
    edge = _edge(trail.DEPLOYER, trail.ADMIN, EdgeVerb.CAN_ASSUME, "sts:AssumeRole")
    status = analyzer.edge(edge)
    assert status.status is EdgeStatus.USED
    assert status.count == 1
    assert analyzer.edge(edge) is status  # cached


def test_member_of_is_structural_and_groups_act_through_members() -> None:
    group = "arn:aws:iam::1:group/devs"
    member = "arn:aws:iam::1:user/bob"
    target = "arn:aws:iam::1:role/admin"
    env = Environment.model_validate(
        {
            "environment_id": "g",
            "name": "g",
            "identities": [
                {
                    "identity_id": member,
                    "name": "bob",
                    "type": "user",
                    "account": "1",
                    "group_ids": [group],
                },
                {"identity_id": group, "name": "devs", "type": "group", "account": "1"},
                {"identity_id": target, "name": "admin", "type": "role", "account": "1"},
            ],
        }
    )
    index = UsageIndex(
        events=[_event(0, member, "sts:AssumeRole", target=target, new_session="s")]
    ).finalize()
    analyzer = UsageAnalyzer(index, env)
    member_of = _edge(member, group, EdgeVerb.MEMBER_OF, "member")
    assume = _edge(group, target, EdgeVerb.CAN_ASSUME, "sts:AssumeRole")
    assert analyzer.edge(member_of).status is EdgeStatus.STRUCTURAL
    assert analyzer.edge(assume).status is EdgeStatus.EXERCISED
    path = EscalationPath(
        source_id=member,
        target_id=target,
        kind=EscalationKind.REACH_ADMIN,
        edges=(member_of, assume),
    )
    usage = analyzer.path(path)
    assert usage.exercised
    assert usage.used_edges == 1
    assert usage.unused_edges == 0
    assert usage.label() == "exercised"


def test_access_advisor_marks_services_used_but_never_exercised(env: Environment) -> None:
    advisor = usage_from_access_advisor(
        {
            "principals": [
                {
                    "id": trail.DEPLOYER,
                    "services": [
                        {"service": "sts", "last_authenticated": "2026-12-01T00:00:00Z"},
                        {"service": "lambda", "last_authenticated": None},
                    ],
                },
                {"id": "", "services": [{"service": "iam"}]},
            ]
        }
    )
    assert advisor.window_end == datetime(2026, 12, 1, tzinfo=UTC)
    analyzer = UsageAnalyzer(advisor, env)
    assume = _edge(trail.DEPLOYER, trail.ADMIN, EdgeVerb.CAN_ASSUME, "sts:AssumeRole")
    passrole = _edge(
        trail.DEPLOYER,
        trail.ADMIN,
        EdgeVerb.CAN_RUN_AS,
        "iam:PassRole+lambda:CreateFunction",
    )
    assert analyzer.edge(assume).status is EdgeStatus.USED
    assert analyzer.edge(passrole).status is EdgeStatus.UNUSED
    one_hop = EscalationPath(
        source_id=trail.DEPLOYER,
        target_id=trail.ADMIN,
        kind=EscalationKind.REACH_ADMIN,
        edges=(assume,),
    )
    assert not analyzer.path(one_hop).exercised
    assert usage_from_access_advisor({}).window_end is None


def test_index_document_round_trip(tmp_path: Path, index: UsageIndex) -> None:
    advisor = usage_from_access_advisor(
        {
            "principals": [
                {
                    "id": trail.ALICE,
                    "services": [
                        {"service": "iam", "last_authenticated": "2026-11-01T00:00:00Z"}
                    ],
                }
            ]
        }
    )
    merged = index.merge(advisor)
    path = tmp_path / "usage.json"
    merged.write(path)
    again = UsageIndex.read(path)
    assert again.events == merged.events
    assert again.services == merged.services
    assert again.window_start == merged.window_start
    assert again.summary() == merged.summary()
    assert again.summary()["assume_role_calls"] == 2
    assert again.summary()["denied"] == 1
    assert again.service_last_used(trail.ALICE, "iam:CreateUser") == datetime(
        2026, 11, 1, tzinfo=UTC
    )
    assert again.usage(trail.ALICE, "STS:assumerole") is not None
    assert again.usage(trail.ALICE, "iam:AttachUserPolicy") is None  # denied only


def test_index_document_rejections() -> None:
    with pytest.raises(ValueError, match="not a trustmesh-usage"):
        UsageIndex.from_dict({"format": "other"})
    with pytest.raises(ValueError, match="newer"):
        UsageIndex.from_dict({"format": "trustmesh-usage", "version": 99})
    with pytest.raises(ValueError, match="bad event time"):
        UsageIndex.from_dict(
            {
                "format": "trustmesh-usage",
                "events": [["x", "p", "a", "", "", "", "", [], False]],
            }
        )


def test_merge_keeps_the_latest_service_time() -> None:
    older = UsageIndex(services={("p", "iam"): datetime(2026, 1, 1, tzinfo=UTC)})
    newer = UsageIndex(services={("p", "iam"): datetime(2026, 6, 1, tzinfo=UTC)})
    assert older.merge(newer).services[("p", "iam")].month == 6
    assert newer.merge(older).services[("p", "iam")].month == 6
    assert UsageIndex().summary()["window_start"] is None


def test_parse_time() -> None:
    assert parse_time("2026-12-01T09:00:00Z") == trail.T0
    assert parse_time("2026-12-01T09:00:00") == trail.T0
    assert parse_time(datetime(2026, 12, 1, 9)) == trail.T0
    assert parse_time("") is None
    assert parse_time("yesterday") is None


def test_resolver(env: Environment) -> None:
    resolver = Resolver(env)
    assert resolver.identity(trail.DEPLOYER) == trail.DEPLOYER
    assert (
        resolver.identity("arn:aws:sts::111122223333:assumed-role/ci-deployer/session")
        == trail.DEPLOYER
    )
    assert resolver.identity("arn:aws:iam::111122223333:role/some/path/ci-deployer") == (
        trail.DEPLOYER
    )
    assert resolver.identity("role/admin") == trail.ADMIN
    assert resolver.identity("role/missing") is None
    assert resolver.identity("arn:aws:iam::999999999999:role/admin") is None
    assert resolver.identity("arn:aws:s3:::bucket") is None
    assert resolver.identity("") is None
    assert resolver.reference("arn:aws:s3:::bucket") == "arn:aws:s3:::bucket"
    assert (
        resolver.identity("arn:aws:iam::999988887777:root")
        == "arn:aws:iam::999988887777:root"
    )


@pytest.mark.parametrize(
    ("arn", "expected"),
    [
        ("arn:aws:iam::1:role/a/b/c", ("1", "role", "c")),
        ("arn:aws:iam::1:root", ("1", "root", "")),
        ("arn:aws:sts::1:assumed-role/r/s", ("1", "role", "r")),
        ("arn:aws:iam::1:policy/p", None),
        ("arn:aws:iam::1:role", None),
        ("arn:aws:s3:::bucket", None),
        ("not-an-arn", None),
    ],
)
def test_parse_iam_arn(arn: str, expected: tuple[str, str, str] | None) -> None:
    assert parse_iam_arn(arn) == expected
