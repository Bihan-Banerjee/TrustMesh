"""Mark edges and escalation paths with what CloudTrail saw.

Each edge gets one status:

- ``exercised``: the source made the call against this edge's target (an
  ``AssumeRole`` of that role, a ``CreateFunction`` passing that role, ...);
- ``used``: the source made the call, against some target;
- ``unused``: no successful call in the window;
- ``structural``: group membership, which no API call exercises.

A path is *exercised* when its edges happened in order: each hop's call came after
the previous one and within ``chain_window`` of it, and a hop after an
``AssumeRole`` was made from the session that ``AssumeRole`` created.
``iam:PassRole`` is never logged on its own, so a ``PassRole+CreateFunction`` edge
is judged by the ``CreateFunction`` call and the role it names.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from trustmesh.ir.edges import EdgeVerb, PermissionEdge
from trustmesh.ir.models import Environment
from trustmesh.reach.model import EscalationPath
from trustmesh.usage.model import UsageEvent, UsageIndex, format_time
from trustmesh.usage.resolve import Resolver

DEFAULT_CHAIN_WINDOW = timedelta(hours=24)
_IMPLICIT = {"iam:passrole"}


class EdgeStatus(StrEnum):
    EXERCISED = "exercised"
    USED = "used"
    UNUSED = "unused"
    STRUCTURAL = "structural"


@dataclass(frozen=True)
class EdgeUsage:
    """What the window shows for one edge."""

    src: str
    dst: str
    verb: str
    action: str
    status: EdgeStatus
    count: int = 0
    last_seen: datetime | None = None

    @property
    def used(self) -> bool:
        return self.status in (EdgeStatus.USED, EdgeStatus.EXERCISED)

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "verb": self.verb,
            "action": self.action,
            "status": self.status.value,
            "count": self.count,
            "last_seen": format_time(self.last_seen) if self.last_seen else None,
        }


@dataclass(frozen=True)
class PathUsage:
    """Edge statuses for one path, and whether the whole chain was exercised."""

    edges: tuple[EdgeUsage, ...]
    exercised: bool
    evidence: tuple[UsageEvent, ...] = ()

    @property
    def counted(self) -> tuple[EdgeUsage, ...]:
        return tuple(e for e in self.edges if e.status is not EdgeStatus.STRUCTURAL)

    @property
    def used_edges(self) -> int:
        return sum(1 for e in self.counted if e.used)

    @property
    def unused_edges(self) -> int:
        return len(self.counted) - self.used_edges

    @property
    def used_fraction(self) -> float:
        counted = self.counted
        return self.used_edges / len(counted) if counted else 0.0

    @property
    def factor(self) -> float:
        """0 for an untouched path, 1 for one exercised end to end."""

        return round(0.5 * self.used_fraction + (0.5 if self.exercised else 0.0), 4)

    def label(self) -> str:
        if self.exercised:
            return "exercised"
        counted = self.counted
        if not counted:
            return "-"
        if self.used_edges == 0:
            return "unused"
        return f"{self.used_edges}/{len(counted)} used"

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label(),
            "exercised": self.exercised,
            "used_edges": self.used_edges,
            "unused_edges": self.unused_edges,
            "factor": self.factor,
            "edges": [e.to_dict() for e in self.edges],
            "evidence": [
                {
                    "time": format_time(e.time),
                    "principal": e.principal,
                    "action": e.action,
                    "session": e.session,
                    "source_identity": e.source_identity,
                }
                for e in self.evidence
            ],
        }


def _parts(edge: PermissionEdge) -> list[str]:
    parts = [p.strip().lower() for p in edge.action.split("+") if p.strip()]
    logged = [p for p in parts if p not in _IMPLICIT]
    return logged or parts


class UsageAnalyzer:
    """Answers usage questions for one environment against one index."""

    def __init__(
        self,
        index: UsageIndex,
        env: Environment,
        *,
        chain_window: timedelta = DEFAULT_CHAIN_WINDOW,
    ) -> None:
        self.index = index
        self.env = env
        self.chain_window = chain_window
        self.resolver = Resolver(env)
        self._events: dict[tuple[str, str], list[UsageEvent]] = defaultdict(list)
        for event in index.events:
            if not event.denied:
                principal = self.resolver.reference(event.principal)
                self._events[(principal, event.action.lower())].append(event)
        services: dict[tuple[str, str], datetime] = {}
        for (principal, service), when in index.services.items():
            services[(self.resolver.reference(principal), service)] = when
        self._services = services
        self._edge_cache: dict[tuple[str, str, str, str, str], EdgeUsage] = {}

    # Edges

    def _actors(self, src: str) -> list[str]:
        members = self.resolver.members(src)
        return members or [src]

    def _matches_target(self, event: UsageEvent, edge: PermissionEdge) -> bool:
        if edge.verb is EdgeVerb.CAN_ASSUME:
            return self.resolver.reference(event.target) == edge.dst
        return any(self.resolver.reference(ref) == edge.dst for ref in event.references)

    def edge(self, edge: PermissionEdge, actor: str | None = None) -> EdgeUsage:
        """The status of one edge; ``actor`` overrides who is expected to call it."""

        key = (edge.src, edge.dst, edge.verb.value, edge.action, actor or "")
        cached = self._edge_cache.get(key)
        if cached is not None:
            return cached
        result = self._edge(edge, actor)
        self._edge_cache[key] = result
        return result

    def _edge(self, edge: PermissionEdge, actor: str | None) -> EdgeUsage:
        def usage(
            status: EdgeStatus, count: int = 0, last_seen: datetime | None = None
        ) -> EdgeUsage:
            return EdgeUsage(
                edge.src, edge.dst, edge.verb.value, edge.action, status, count, last_seen
            )

        if edge.verb is EdgeVerb.MEMBER_OF:
            return usage(EdgeStatus.STRUCTURAL)
        actors = [actor] if actor else self._actors(edge.src)
        count = 0
        last: datetime | None = None
        exercised = False
        for who in actors:
            for part in _parts(edge):
                for event in self._events.get((who, part), []):
                    count += 1
                    if last is None or event.time > last:
                        last = event.time
                    if not exercised and self._matches_target(event, edge):
                        exercised = True
        if count:
            status = EdgeStatus.EXERCISED if exercised else EdgeStatus.USED
            return usage(status, count, last)
        for who in actors:
            for part in _parts(edge):
                when = self._services.get((who, part.split(":", 1)[0]))
                if when is not None:
                    return usage(EdgeStatus.USED, last_seen=when)
        return usage(EdgeStatus.UNUSED)

    # Paths

    def path(self, path: EscalationPath) -> PathUsage:
        statuses: list[EdgeUsage] = []
        actor = path.source_id
        for edge in path.edges:
            if edge.verb is EdgeVerb.MEMBER_OF:
                statuses.append(self.edge(edge))
                continue
            statuses.append(self.edge(edge, actor=actor))
            actor = edge.dst
        evidence = self._chain(path)
        return PathUsage(
            edges=tuple(statuses),
            exercised=evidence is not None,
            evidence=tuple(evidence or ()),
        )

    def _chain(self, path: EscalationPath) -> list[UsageEvent] | None:
        actor = path.source_id
        session = ""
        after: datetime | None = None
        evidence: list[UsageEvent] = []
        for edge in path.edges:
            if edge.verb is EdgeVerb.MEMBER_OF:
                continue
            found = self._next(actor, session, edge, after)
            if found is None:
                return None
            evidence.append(found)
            after = found.time
            actor = edge.dst
            session = found.new_session if edge.verb is EdgeVerb.CAN_ASSUME else ""
        return evidence or None

    def _next(
        self, actor: str, session: str, edge: PermissionEdge, after: datetime | None
    ) -> UsageEvent | None:
        best: UsageEvent | None = None
        for part in _parts(edge):
            for event in self._events.get((actor, part), []):
                if after is not None and (
                    event.time < after or event.time > after + self.chain_window
                ):
                    continue
                if session and event.session and event.session != session:
                    continue
                if not self._matches_target(event, edge):
                    continue
                if best is None or event.time < best.time:
                    best = event
        return best

    def graph_status(
        self, edges: list[PermissionEdge]
    ) -> dict[tuple[str, str, str, str], str]:
        """Status per (src, dst, verb, action), for annotating a whole graph."""

        return {
            (e.src, e.dst, e.verb.value, e.action): self.edge(e).status.value
            for e in edges
        }
