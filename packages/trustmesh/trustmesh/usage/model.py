"""Observed API usage: what principals actually called, and when.

A :class:`UsageIndex` holds the calls read from CloudTrail (or, at service
granularity, from IAM access-advisor data). Analysis uses it to mark each graph
edge used or unused, to boost paths that were exercised, and to prefer removing
grants nobody uses.

The index serializes to a small JSON document (``"format": "trustmesh-usage"``),
so a trail is read once with ``trustmesh ingest cloudtrail`` and reused by
``analyze``, ``check`` and ``remediate``.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

FORMAT = "trustmesh-usage"
FORMAT_VERSION = 1


def parse_time(value: Any) -> datetime | None:
    """Parse an ISO 8601 timestamp (``Z`` allowed); naive times are UTC."""

    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def format_time(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class UsageEvent:
    """One API call.

    ``principal`` is the calling identity (the role ARN for a role session) and
    ``session`` the session ARN that made the call. ``references`` holds the
    identities and resources the request named: ARNs as given, and bare names as
    ``role/NAME``, ``user/NAME`` or ``group/NAME``. For an ``sts:AssumeRole*`` call,
    ``target`` is the role assumed and ``new_session`` the session it created.
    """

    time: datetime
    principal: str
    action: str
    session: str = ""
    source_identity: str = ""
    target: str = ""
    new_session: str = ""
    references: tuple[str, ...] = ()
    denied: bool = False

    def to_list(self) -> list[Any]:
        return [
            format_time(self.time),
            self.principal,
            self.action,
            self.session,
            self.source_identity,
            self.target,
            self.new_session,
            list(self.references),
            self.denied,
        ]

    @classmethod
    def from_list(cls, row: list[Any]) -> UsageEvent:
        when = parse_time(row[0])
        if when is None:
            raise ValueError(f"bad event time: {row[0]!r}")
        return cls(
            time=when,
            principal=str(row[1]),
            action=str(row[2]),
            session=str(row[3]),
            source_identity=str(row[4]),
            target=str(row[5]),
            new_session=str(row[6]),
            references=tuple(str(r) for r in row[7]),
            denied=bool(row[8]),
        )


@dataclass
class UsageRecord:
    """How often one principal called one action in the window."""

    principal: str
    action: str
    count: int = 0
    denied: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def add(self, when: datetime, denied: bool) -> None:
        if denied:
            self.denied += 1
            return
        self.count += 1
        if self.first_seen is None or when < self.first_seen:
            self.first_seen = when
        if self.last_seen is None or when > self.last_seen:
            self.last_seen = when


@dataclass
class UsageIndex:
    """Calls observed in a time window, indexed by principal and action.

    ``services`` holds service-granularity data (IAM access advisor): the last time
    a principal used any action of a service. It answers "used" for every action of
    that service but never proves a specific path was exercised.
    """

    events: list[UsageEvent] = field(default_factory=list)
    services: dict[tuple[str, str], datetime] = field(default_factory=dict)
    window_start: datetime | None = None
    window_end: datetime | None = None
    sources: list[str] = field(default_factory=list)
    _records: dict[tuple[str, str], UsageRecord] | None = field(
        default=None, init=False, repr=False, compare=False
    )

    def add(self, event: UsageEvent) -> None:
        self.events.append(event)
        self._records = None

    def extend(self, events: Iterable[UsageEvent]) -> None:
        self.events.extend(events)
        self._records = None

    def finalize(self) -> UsageIndex:
        """Sort events by time and widen the window to cover them."""

        self.events.sort(key=lambda e: (e.time, e.principal, e.action))
        if self.events:
            first, last = self.events[0].time, self.events[-1].time
            if self.window_start is None or first < self.window_start:
                self.window_start = first
            if self.window_end is None or last > self.window_end:
                self.window_end = last
        self._records = None
        return self

    def records(self) -> dict[tuple[str, str], UsageRecord]:
        """Per (principal, lowercased action) totals."""

        if self._records is None:
            records: dict[tuple[str, str], UsageRecord] = {}
            for event in self.events:
                key = (event.principal, event.action.lower())
                record = records.get(key)
                if record is None:
                    record = records[key] = UsageRecord(event.principal, event.action)
                record.add(event.time, event.denied)
            self._records = records
        return self._records

    def usage(self, principal: str, action: str) -> UsageRecord | None:
        """The successful calls of ``action`` by ``principal``, if any."""

        record = self.records().get((principal, action.lower()))
        if record is not None and record.count:
            return record
        return None

    def service_last_used(self, principal: str, action: str) -> datetime | None:
        service = action.split(":", 1)[0].lower()
        return self.services.get((principal, service))

    def principals(self) -> set[str]:
        return {e.principal for e in self.events} | {p for p, _ in self.services}

    def by_principal(self, principal: str) -> Iterator[UsageEvent]:
        return (e for e in self.events if e.principal == principal and not e.denied)

    def summary(self) -> dict[str, Any]:
        records = self.records()
        return {
            "events": len(self.events),
            "denied": sum(1 for e in self.events if e.denied),
            "principals": len(self.principals()),
            "actions": len({a for _, a in records}),
            "assume_role_calls": sum(1 for e in self.events if e.target and not e.denied),
            "window_start": format_time(self.window_start) if self.window_start else None,
            "window_end": format_time(self.window_end) if self.window_end else None,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "window_start": format_time(self.window_start) if self.window_start else None,
            "window_end": format_time(self.window_end) if self.window_end else None,
            "sources": list(self.sources),
            "events": [e.to_list() for e in self.events],
            "services": [
                [principal, service, format_time(when)]
                for (principal, service), when in sorted(self.services.items())
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> UsageIndex:
        if not isinstance(data, dict) or data.get("format") != FORMAT:
            raise ValueError(f"not a {FORMAT} document")
        if int(data.get("version", 0)) > FORMAT_VERSION:
            raise ValueError(
                f"{FORMAT} version {data.get('version')} is newer than this TrustMesh reads"
            )
        services: dict[tuple[str, str], datetime] = {}
        for principal, service, when in data.get("services", []):
            parsed = parse_time(when)
            if parsed is not None:
                services[(str(principal), str(service).lower())] = parsed
        index = cls(
            events=[UsageEvent.from_list(row) for row in data.get("events", [])],
            services=services,
            window_start=parse_time(data.get("window_start")),
            window_end=parse_time(data.get("window_end")),
            sources=[str(s) for s in data.get("sources", [])],
        )
        return index.finalize()

    def write(self, path: Path) -> None:
        path.write_text(
            json.dumps(self.to_dict(), separators=(",", ":")), encoding="utf-8"
        )

    @classmethod
    def read(cls, path: Path) -> UsageIndex:
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8-sig")))

    def merge(self, other: UsageIndex) -> UsageIndex:
        merged = UsageIndex(
            events=[*self.events, *other.events],
            services={**self.services},
            window_start=_min_time(self.window_start, other.window_start),
            window_end=_max_time(self.window_end, other.window_end),
            sources=[*self.sources, *other.sources],
        )
        for key, when in other.services.items():
            current = merged.services.get(key)
            if current is None or when > current:
                merged.services[key] = when
        return merged.finalize()


def _min_time(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    return min(a, b)


def _max_time(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)
