"""Shared helpers for the export formats: one flat view of each report finding."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Node:
    uid: str
    label: str
    type: str
    account: str
    cloud: str
    external: bool


@dataclass(frozen=True)
class Row:
    """A finding plus the graph context every exporter needs."""

    finding: dict[str, Any]
    source: Node
    target: Node
    controls: tuple[str, ...]

    @property
    def id(self) -> str:
        return str(self.finding["id"])

    @property
    def fingerprint(self) -> str:
        return str(self.finding.get("fingerprint") or self.finding["id"])

    @property
    def severity(self) -> str:
        return str(self.finding.get("severity", "medium"))

    @property
    def risk_score(self) -> float:
        return float(self.finding.get("risk_score", 0.0))

    @property
    def confidence(self) -> float:
        return float(self.finding.get("confidence", 0.0))

    @property
    def techniques(self) -> list[str]:
        return [str(t) for t in self.finding.get("technique_ids") or []]

    @property
    def narrative(self) -> str:
        return str(self.finding.get("narrative", ""))

    @property
    def suppressed(self) -> dict[str, Any] | None:
        value = self.finding.get("suppressed")
        return value if isinstance(value, dict) else None

    @property
    def title(self) -> str:
        return f"Privilege escalation: {self.source.label} can reach {self.target.label}"


def _node(nodes: dict[str, dict[str, Any]], uid: str, cloud: str) -> Node:
    attrs = nodes.get(uid, {})
    return Node(
        uid=uid,
        label=str(attrs.get("label") or uid),
        type=str(attrs.get("type") or attrs.get("kind") or "identity"),
        account=str(attrs.get("account") or ""),
        cloud=str(attrs.get("cloud") or cloud),
        external=str(attrs.get("external", "")).lower() == "true",
    )


def rows(report: dict[str, Any], *, with_controls: bool = True) -> list[Row]:
    """Each finding with its source and target nodes and related controls."""

    from trustmesh.compliance import control_index

    nodes = {
        node["key"]: node.get("attributes", {})
        for node in report.get("graph", {}).get("nodes", [])
    }
    cloud = str(report.get("cloud", "aws"))
    index = control_index(report) if with_controls else {}
    return [
        Row(
            finding=f,
            source=_node(nodes, str(f.get("source_id", "")), cloud),
            target=_node(nodes, str(f.get("target_id", "")), cloud),
            controls=tuple(index.get(f["id"], ())),
        )
        for f in report.get("findings", [])
    ]


def now_utc(now: datetime | None) -> datetime:
    moment = now or datetime.now(UTC)
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def product_version() -> str:
    from trustmesh import __version__

    return __version__
