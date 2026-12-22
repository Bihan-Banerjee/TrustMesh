"""Reading CloudTrail: record shapes, principals, actions, and the three sources."""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from tests.usage import trail
from trustmesh.ingest.fixture import load_environment
from trustmesh.usage.cloudtrail import (
    action_of,
    build_index,
    event_from_record,
    parse_s3_uri,
    principal_of,
    records_from_document,
    records_from_lookup,
    records_from_paths,
    records_from_s3,
    records_from_text,
)

STARTER = (
    Path(__file__).resolve().parents[2] / "scenarios" / "starter-org" / "environment.json"
)


def test_action_of_strips_lambda_api_versions() -> None:
    assert action_of({"eventSource": "iam.amazonaws.com", "eventName": "ListUsers"}) == (
        "iam:ListUsers"
    )
    assert (
        action_of(
            {"eventSource": "lambda.amazonaws.com", "eventName": "CreateFunction20150331"}
        )
        == "lambda:CreateFunction"
    )
    assert (
        action_of(
            {
                "eventSource": "lambda.amazonaws.com",
                "eventName": "UpdateFunctionCode20150331v2",
            }
        )
        == "lambda:UpdateFunctionCode"
    )
    assert action_of({"eventName": "ListUsers"}) == ""


@pytest.mark.parametrize(
    ("identity", "expected"),
    [
        (trail.user(trail.ALICE), (trail.ALICE, "")),
        (
            trail.session(trail.DEPLOYER, "s1"),
            (trail.DEPLOYER, "arn:aws:sts::111122223333:assumed-role/ci-deployer/s1"),
        ),
        (
            {"type": "Root", "accountId": "111122223333"},
            ("arn:aws:iam::111122223333:root", ""),
        ),
        (
            {
                "type": "WebIdentityUser",
                "identityProvider": "token.actions.githubusercontent.com",
            },
            ("token.actions.githubusercontent.com", ""),
        ),
        ({"type": "AWSService", "invokedBy": "ec2.amazonaws.com"}, ("", "")),
        (
            {"type": "AWSAccount", "accountId": "999988887777"},
            ("arn:aws:iam::999988887777:root", ""),
        ),
        ({"type": "AWSAccount"}, ("", "")),
    ],
)
def test_principal_of(identity: dict[str, Any], expected: tuple[str, str]) -> None:
    assert principal_of(identity) == expected


def test_assume_role_records_target_session_and_source_identity() -> None:
    event = event_from_record(trail.records()[1])
    assert event is not None
    assert event.principal == trail.DEPLOYER
    assert event.session.endswith("assumed-role/ci-deployer/alice-1")
    assert event.target == trail.ADMIN
    assert event.new_session.endswith("assumed-role/admin/alice-2")
    assert event.source_identity == "alice"
    assert event.action == "sts:AssumeRole"


def test_references_collect_arns_and_names() -> None:
    lambda_event = event_from_record(trail.records()[3])
    assert lambda_event is not None
    assert lambda_event.references == ("arn:aws:iam::111122223333:role/build-runner",)
    denied = event_from_record(trail.records()[4])
    assert denied is not None
    assert denied.denied
    assert "user/alice" in denied.references
    nested = event_from_record(
        {
            "eventTime": trail.at(0),
            "eventSource": "ec2.amazonaws.com",
            "eventName": "RunInstances",
            "userIdentity": trail.user(trail.ALICE),
            "requestParameters": {
                "iamInstanceProfile": {
                    "arn": "arn:aws:iam::111122223333:instance-profile/p"
                },
                "tags": [{"key": "a"}, "arn:aws:iam::111122223333:role/x"],
            },
        }
    )
    assert nested is not None
    assert set(nested.references) == {
        "arn:aws:iam::111122223333:instance-profile/p",
        "arn:aws:iam::111122223333:role/x",
    }


def test_unusable_records_are_skipped() -> None:
    assert event_from_record({"eventSource": "iam.amazonaws.com"}) is None
    assert event_from_record(trail.records()[5]) is None  # an AWS service call
    assert (
        event_from_record(
            {"eventTime": "nope", "eventSource": "iam.amazonaws.com", "eventName": "X"}
        )
        is None
    )


def test_document_shapes() -> None:
    record = trail.records()[0]
    lookup = {"Events": [{"EventId": "1", "CloudTrailEvent": json.dumps(record)}]}
    assert list(records_from_document({"Records": [record]})) == [record]
    assert list(records_from_document(lookup)) == [record]
    assert list(records_from_document([record, {"Records": [record]}])) == [
        record,
        record,
    ]
    assert list(records_from_document("text")) == []
    jsonl = "\n".join(json.dumps(r) for r in trail.records()[:2])
    assert len(list(records_from_text(jsonl))) == 2
    assert list(records_from_text("  ")) == []


def test_files_plain_gzip_and_directories(tmp_path: Path) -> None:
    plain = tmp_path / "a.json"
    plain.write_text(json.dumps(trail.document()), encoding="utf-8")
    nested = tmp_path / "logs" / "2026" / "12"
    nested.mkdir(parents=True)
    (nested / "b.json.gz").write_bytes(
        gzip.compress(json.dumps(trail.document()).encode())
    )
    (nested / "notes.txt").write_text("ignored", encoding="utf-8")
    assert len(list(records_from_paths([plain]))) == 6
    assert len(list(records_from_paths([tmp_path]))) == 12


def test_build_index_with_env_keeps_known_identities() -> None:
    env = load_environment(STARTER)
    index = build_index(trail.records(), env=env, source="unit")
    principals = index.principals()
    assert principals <= {i.identity_id for i in env.identities}
    assert trail.ALICE in principals
    assert index.sources == ["unit"]
    assert index.window_start == datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    unknown = build_index(
        [
            trail.call(
                0,
                trail.user("arn:aws:iam::111122223333:user/mallory"),
                "iam.amazonaws.com",
                "ListUsers",
            )
        ],
        env=env,
    )
    assert unknown.events == []


def test_build_index_without_env_keeps_raw_arns() -> None:
    index = build_index(trail.records())
    assert trail.ALICE in index.principals()
    assert len(index.events) == 5


class _Body:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def read(self) -> bytes:
        return self.data


def test_s3_reads_every_object_under_the_prefix() -> None:
    boto3 = pytest.importorskip("boto3")
    moto = pytest.importorskip("moto")
    with moto.mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="trail")
        body = gzip.compress(json.dumps(trail.document()).encode())
        s3.put_object(Bucket="trail", Key="AWSLogs/111122223333/a.json.gz", Body=body)
        s3.put_object(Bucket="trail", Key="AWSLogs/111122223333/b.json.gz", Body=body)
        s3.put_object(Bucket="trail", Key="AWSLogs/111122223333/dir/", Body=b"")
        s3.put_object(Bucket="trail", Key="other/c.json.gz", Body=body)
        records = list(records_from_s3("s3://trail/AWSLogs/", s3))
        assert len(records) == 12
        assert len(list(records_from_s3("s3://trail/AWSLogs/", s3, max_objects=1))) == 6


def test_parse_s3_uri() -> None:
    assert parse_s3_uri("s3://bucket/a/b") == ("bucket", "a/b")
    assert parse_s3_uri("s3://bucket") == ("bucket", "")
    with pytest.raises(ValueError):
        parse_s3_uri("https://bucket")
    with pytest.raises(ValueError):
        parse_s3_uri("s3:///prefix")


class _Paginator:
    def __init__(self, pages: list[dict[str, Any]]) -> None:
        self.pages = pages
        self.kwargs: dict[str, Any] = {}

    def paginate(self, **kwargs: Any) -> list[dict[str, Any]]:
        self.kwargs = kwargs
        return self.pages


class _CloudTrail:
    def __init__(self, pages: list[dict[str, Any]]) -> None:
        self.paginator = _Paginator(pages)

    def get_paginator(self, name: str) -> _Paginator:
        assert name == "lookup_events"
        return self.paginator


def test_lookup_reads_the_window() -> None:
    pages = [
        {"Events": [{"CloudTrailEvent": json.dumps(r)} for r in trail.records()[:3]]},
        {"Events": [{"CloudTrailEvent": json.dumps(trail.records()[3])}]},
    ]
    client = _CloudTrail(pages)
    now = datetime(2026, 12, 2, tzinfo=UTC)
    assert len(list(records_from_lookup(client, days=7, now=now))) == 4
    assert client.paginator.kwargs["EndTime"] == now
    assert (now - client.paginator.kwargs["StartTime"]).days == 7
