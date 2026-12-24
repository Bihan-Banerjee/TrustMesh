"""Read CloudTrail records into a :class:`~trustmesh.usage.model.UsageIndex`.

Three sources, all read-only:

- files: CloudTrail log files as delivered to S3 (``{"Records": [...]}``, plain or
  gzipped), ``aws cloudtrail lookup-events`` output, or JSON Lines; a directory is
  read recursively;
- S3: the log objects under an ``s3://bucket/prefix``;
- the CloudTrail ``LookupEvents`` API for the last N days (management events only).

Each record becomes a :class:`UsageEvent` keyed by the calling identity. Role
sessions are attributed to their role, and the session ARN is kept so a chain of
``AssumeRole`` calls can be followed hop by hop.
"""

from __future__ import annotations

import gzip
import json
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from trustmesh.usage.model import UsageEvent, UsageIndex, parse_time

if TYPE_CHECKING:
    from trustmesh.ir.models import Environment

_ASSUME = {"assumerole", "assumerolewithwebidentity", "assumerolewithsaml"}
_DENIED = re.compile(r"accessdenied|unauthorized", re.IGNORECASE)
# Lambda (and a few other services) version their event names: CreateFunction20150331.
_VERSIONED = re.compile(r"\d{8}(v\d+)?$")
_NAME_KEYS = {"roleName": "role", "userName": "user", "groupName": "group"}


def action_of(record: dict[str, Any]) -> str:
    """The IAM action a record represents, such as ``iam:CreatePolicyVersion``."""

    source = str(record.get("eventSource", ""))
    name = str(record.get("eventName", ""))
    service = source.split(".", 1)[0]
    return f"{service}:{_VERSIONED.sub('', name)}" if service and name else ""


def principal_of(identity: dict[str, Any]) -> tuple[str, str]:
    """The (principal ARN, session ARN) of a record's ``userIdentity``.

    Calls made by AWS services on their own behalf have no principal.
    """

    kind = str(identity.get("type", ""))
    arn = str(identity.get("arn", ""))
    if kind == "IAMUser":
        return arn, ""
    if kind == "Root":
        account = str(identity.get("accountId", ""))
        return (f"arn:aws:iam::{account}:root" if account else arn), ""
    if kind in {"AssumedRole", "FederatedUser"}:
        issuer = _mapping(_mapping(identity.get("sessionContext")).get("sessionIssuer"))
        return str(issuer.get("arn") or arn), arn
    if kind == "AWSAccount":
        # A principal in another account (cross-account AssumeRole): only the
        # account is logged, which is what a trust of that account's root allows.
        account = str(identity.get("accountId", ""))
        return (f"arn:aws:iam::{account}:root" if account else ""), ""
    if kind in {"WebIdentityUser", "SAMLUser"}:
        return str(
            identity.get("identityProvider") or identity.get("principalId", "")
        ), ""
    return "", ""


def _references(params: Any, depth: int = 0) -> Iterator[str]:
    if depth > 3:
        return
    if isinstance(params, dict):
        for key, value in params.items():
            if isinstance(value, str):
                if value.startswith("arn:"):
                    yield value
                elif key in _NAME_KEYS and value:
                    yield f"{_NAME_KEYS[key]}/{value}"
            else:
                yield from _references(value, depth + 1)
    elif isinstance(params, list):
        for item in params:
            if isinstance(item, str) and item.startswith("arn:"):
                yield item
            else:
                yield from _references(item, depth + 1)


def _mapping(value: Any) -> dict[str, Any]:
    # CloudTrail writes null for absent nested objects (sessionContext, assumedRoleUser).
    return value if isinstance(value, dict) else {}


def event_from_record(record: dict[str, Any]) -> UsageEvent | None:
    """Turn one CloudTrail record into a usage event, or None to skip it."""

    when = parse_time(record.get("eventTime"))
    action = action_of(record)
    identity = record.get("userIdentity") or {}
    if when is None or not action or not isinstance(identity, dict):
        return None
    principal, session = principal_of(identity)
    if not principal:
        return None
    params = record.get("requestParameters") or {}
    response = record.get("responseElements") or {}
    target = new_session = ""
    source_identity = str(
        _mapping(identity.get("sessionContext")).get("sourceIdentity") or ""
    )
    if action.split(":", 1)[1].lower() in _ASSUME and isinstance(params, dict):
        target = str(params.get("roleArn", ""))
        if isinstance(response, dict):
            new_session = str(_mapping(response.get("assumedRoleUser")).get("arn") or "")
            source_identity = str(response.get("sourceIdentity") or source_identity)
        source_identity = str(params.get("sourceIdentity") or source_identity)
    refs = tuple(dict.fromkeys(_references(params)))
    return UsageEvent(
        time=when,
        principal=principal,
        action=action,
        session=session,
        source_identity=source_identity,
        target=target,
        new_session=new_session,
        references=refs,
        denied=bool(_DENIED.search(str(record.get("errorCode", "") or ""))),
    )


def records_from_document(data: Any) -> Iterator[dict[str, Any]]:
    """Records from a parsed document of any supported shape."""

    if isinstance(data, list):
        for item in data:
            yield from records_from_document(item)
        return
    if not isinstance(data, dict):
        return
    if isinstance(data.get("Records"), list):
        yield from (r for r in data["Records"] if isinstance(r, dict))
    elif isinstance(data.get("Events"), list):
        for event in data["Events"]:
            yield from records_from_document(event)
    elif "CloudTrailEvent" in data:
        raw = data["CloudTrailEvent"]
        # LookupEvents nests the record as a JSON string; anything but an object is skipped.
        yield from records_from_document(json.loads(raw) if isinstance(raw, str) else raw)
    elif "eventName" in data:
        yield data


def records_from_text(text: str) -> Iterator[dict[str, Any]]:
    stripped = text.strip()
    if not stripped:
        return
    try:
        yield from records_from_document(json.loads(stripped))
    except json.JSONDecodeError:
        for line in stripped.splitlines():
            if line.strip():
                yield from records_from_document(json.loads(line))


def _read_bytes(name: str, raw: bytes) -> str:
    if name.endswith(".gz") or raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return raw.decode("utf-8-sig")


def records_from_paths(paths: Iterable[Path]) -> Iterator[dict[str, Any]]:
    """Records from files and directories (``*.json``, ``*.json.gz``, ``*.jsonl``)."""

    for path in paths:
        if path.is_dir():
            files = sorted(
                p
                for p in path.rglob("*")
                if p.is_file() and p.name.endswith((".json", ".json.gz", ".jsonl", ".gz"))
            )
        else:
            files = [path]
        for file in files:
            yield from records_from_text(_read_bytes(file.name, file.read_bytes()))


def parse_s3_uri(uri: str) -> tuple[str, str]:
    if not uri.startswith("s3://"):
        raise ValueError(f"not an s3:// URI: {uri}")
    bucket, _, prefix = uri[5:].partition("/")
    if not bucket:
        raise ValueError(f"no bucket in {uri}")
    return bucket, prefix


def records_from_s3(
    uri: str, client: Any, *, max_objects: int | None = None
) -> Iterator[dict[str, Any]]:
    """Records from every log object under an S3 prefix."""

    bucket, prefix = parse_s3_uri(uri)
    paginator = client.get_paginator("list_objects_v2")
    seen = 0
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = str(obj["Key"])
            if key.endswith("/"):
                continue
            body = client.get_object(Bucket=bucket, Key=key)["Body"].read()
            yield from records_from_text(_read_bytes(key, body))
            seen += 1
            if max_objects is not None and seen >= max_objects:
                return


def records_from_lookup(
    client: Any, *, days: int, now: datetime | None = None
) -> Iterator[dict[str, Any]]:
    """Management events from the CloudTrail ``LookupEvents`` API."""

    end = now or datetime.now(tz=UTC)
    start = end - timedelta(days=days)
    paginator = client.get_paginator("lookup_events")
    for page in paginator.paginate(StartTime=start, EndTime=end):
        for event in page.get("Events", []):
            yield from records_from_document(event)


def build_index(
    records: Iterable[dict[str, Any]],
    *,
    env: Environment | None = None,
    source: str = "",
) -> UsageIndex:
    """Index records. With ``env``, only calls by its identities are kept, keyed by id."""

    from trustmesh.usage.resolve import Resolver

    resolver = Resolver(env) if env is not None else None
    index = UsageIndex(sources=[source] if source else [])
    for record in records:
        event = event_from_record(record)
        if event is None:
            continue
        if resolver is not None:
            principal = resolver.identity(event.principal)
            if principal is None:
                continue
            target = resolver.identity(event.target) if event.target else None
            event = UsageEvent(
                time=event.time,
                principal=principal,
                action=event.action,
                session=event.session,
                source_identity=event.source_identity,
                target=target or event.target,
                new_session=event.new_session,
                references=event.references,
                denied=event.denied,
            )
        index.add(event)
    return index.finalize()
