"""Edge cases of CloudTrail parsing, the usage index and the usage analyzer."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from tests.usage import trail
from trustmesh.ir.edges import EdgeVerb, PermissionEdge
from trustmesh.ir.models import Environment, Identity, IdentityType
from trustmesh.usage import UsageAnalyzer, UsageEvent, UsageIndex
from trustmesh.usage.annotate import EdgeStatus, EdgeUsage, PathUsage
from trustmesh.usage.cloudtrail import (
    _references,
    event_from_record,
    principal_of,
    records_from_document,
    records_from_text,
)
from trustmesh.usage.model import _max_time, _min_time
from trustmesh.usage.resolve import Resolver
from trustmesh.validate.last_accessed import _parse_dt, unused_permissions

ROLE = "arn:aws:iam::111111111111:role/deployer"


def _assume(**overrides: object) -> dict[str, object]:
    record: dict[str, object] = {
        "eventTime": "2026-01-01T00:00:00Z",
        "eventSource": "sts.amazonaws.com",
        "eventName": "AssumeRole",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111111111111:user/a"},
        "requestParameters": {"roleArn": ROLE},
    }
    record.update(overrides)
    return record


def test_null_nested_objects_do_not_crash_the_parser() -> None:
    """Regression: CloudTrail writes null for absent objects; this used to raise."""

    identity = {
        "type": "AssumedRole",
        "arn": "arn:aws:sts::1:assumed-role/r/s",
        "sessionContext": None,
    }
    assert principal_of(identity) == (
        "arn:aws:sts::1:assumed-role/r/s",
        "arn:aws:sts::1:assumed-role/r/s",
    )
    no_issuer = {**identity, "sessionContext": {"sessionIssuer": None}}
    assert principal_of(no_issuer)[0] == "arn:aws:sts::1:assumed-role/r/s"
    event = event_from_record(_assume(responseElements={"assumedRoleUser": None}))
    assert event is not None and event.target == ROLE and event.new_session == ""
    null_context = _assume(
        userIdentity={
            "type": "IAMUser",
            "arn": "arn:aws:iam::1:user/a",
            "sessionContext": None,
        }
    )
    assert event_from_record(null_context) is not None


def test_an_assume_role_response_that_is_not_an_object_is_ignored() -> None:
    event = event_from_record(_assume(responseElements="denied"))
    assert event is not None and event.new_session == ""


def test_lookup_events_with_non_object_payloads_are_skipped() -> None:
    assert list(records_from_document({"CloudTrailEvent": "[1, 2]"})) == []
    assert list(records_from_document({"something": "else"})) == []
    lines = "\n".join([json.dumps(_assume()), "", json.dumps(_assume())])
    assert len(list(records_from_text(lines))) == 2


def test_deeply_nested_references_stop_at_four_levels() -> None:
    deep: object = "arn:aws:s3:::too-deep"
    for _ in range(5):
        deep = {"nested": deep}
    assert list(_references(deep)) == []
    assert list(_references([{"roleName": "x"}, "arn:aws:iam::1:role/y"])) == [
        "role/x",
        "arn:aws:iam::1:role/y",
    ]


def test_index_time_helpers_and_add() -> None:
    a = datetime(2026, 1, 1, tzinfo=UTC)
    b = a + timedelta(days=1)
    assert _min_time(a, None) == a and _max_time(a, None) == a
    assert _min_time(a, b) == a and _max_time(a, b) == b
    index = UsageIndex()
    index.add(UsageEvent(time=a, principal="p", action="s3:GetObject"))
    assert index.records()


def test_a_path_with_only_structural_edges_has_no_label() -> None:
    structural = EdgeUsage("a", "g", "member-of", "", EdgeStatus.STRUCTURAL, 0, None)
    assert PathUsage((structural,), exercised=False).label() == "-"


def test_the_latest_and_earliest_events_win() -> None:
    env = Environment(environment_id="e", identities=[])
    edge = PermissionEdge(
        src=trail.ALICE,
        dst=trail.DEPLOYER,
        verb=EdgeVerb.CAN_ASSUME,
        action="sts:AssumeRole",
    )
    late = UsageEvent(
        time=trail.T0 + timedelta(minutes=9),
        principal=trail.ALICE,
        action="sts:AssumeRole",
        target=trail.DEPLOYER,
    )
    early = UsageEvent(
        time=trail.T0,
        principal=trail.ALICE,
        action="sts:AssumeRole",
        target=trail.DEPLOYER,
    )
    # Out of time order on purpose, so both comparisons see both orders.
    index = UsageIndex(events=[late, early])
    analyzer = UsageAnalyzer(index, env)
    status = analyzer.edge(edge)
    assert status.count == 2 and status.last_seen == late.time
    assert analyzer._next(trail.ALICE, "", edge, None) == early


def test_root_identities_resolve_by_account() -> None:
    root = Identity(
        identity_id="arn:aws:iam::222222222222:root",
        type=IdentityType.ROOT,
        name="root",
        account="222222222222",
    )
    named = Identity(
        identity_id="custom-id", type=IdentityType.USER, name="bob", account="2"
    )
    odd = Identity(
        identity_id="other-id", type=IdentityType.SERVICE, name="svc", account="2"
    )
    resolver = Resolver(Environment(environment_id="e", identities=[root, named, odd]))
    assert resolver.identity("arn:aws:iam::222222222222:root") == root.identity_id


def test_access_advisor_dates_and_blank_services() -> None:
    assert _parse_dt("2026-01-01T00:00:00+00:00") == datetime(2026, 1, 1, tzinfo=UTC)
    assert _parse_dt("not a date") is None
    export = {
        "principals": [
            {
                "id": "p",
                "services": [
                    {"service": "", "last_authenticated": "2026-01-01"},
                    {"service": "s3", "last_authenticated": "2026-01-01"},
                ],
            }
        ]
    }
    (row,) = unused_permissions(export, reference=datetime(2026, 1, 2, tzinfo=UTC))
    assert row.granted == ["s3"]


def test_the_earliest_next_hop_wins_in_either_order() -> None:
    env = Environment(environment_id="e", identities=[])
    edge = PermissionEdge(
        src=trail.ALICE,
        dst=trail.DEPLOYER,
        verb=EdgeVerb.CAN_ASSUME,
        action="sts:AssumeRole",
    )
    early = UsageEvent(
        time=trail.T0,
        principal=trail.ALICE,
        action="sts:AssumeRole",
        target=trail.DEPLOYER,
    )
    late = UsageEvent(
        time=trail.T0 + timedelta(minutes=9),
        principal=trail.ALICE,
        action="sts:AssumeRole",
        target=trail.DEPLOYER,
    )
    analyzer = UsageAnalyzer(UsageIndex(events=[early, late]), env)
    assert analyzer._next(trail.ALICE, "", edge, None) == early


def test_odd_documents_are_tolerated() -> None:
    from trustmesh.validate.access_analyzer import analyzer_external_resources
    from trustmesh.validate.last_accessed import usage_from_access_advisor

    assert list(_references("not a container")) == []
    index = UsageIndex.from_dict(
        {
            "format": "trustmesh-usage",
            "version": 1,
            "services": [["p", "s3", "not a time"], ["p", "iam", "2026-01-01T00:00:00Z"]],
        }
    )
    assert list(index.services) == [("p", "iam")]
    assert analyzer_external_resources({"findings": [{"status": "ACTIVE"}]}) == set()
    advisor = usage_from_access_advisor(
        {
            "principals": [
                {
                    "id": "p",
                    "services": [
                        {"service": "s3", "last_authenticated": "2026-02-01"},
                        {"service": "s3", "last_authenticated": "2026-01-01"},
                    ],
                }
            ]
        }
    )
    assert advisor.services[("p", "s3")] == datetime(2026, 2, 1, tzinfo=UTC)
