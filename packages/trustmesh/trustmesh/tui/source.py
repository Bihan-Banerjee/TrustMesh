"""Where the TUI gets its data: a local environment file or a running API.

Both return the report payload of :func:`trustmesh.reporting.build_report` (the
API serves the same dict at ``/environments/{id}/report``) and timeline points in
the shape of ``/timelines/{scenario}``. The API source uses only the standard
library, so the TUI needs no HTTP client extra, and it sends the API key in the
``X-API-Key`` header only: the key is never logged, shown, or stored.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol


class SourceError(Exception):
    """The data could not be loaded; the message is safe to show."""


class Source(Protocol):
    @property
    def label(self) -> str: ...

    def report(self) -> dict[str, Any]: ...

    def timeline(self, scenario: str) -> list[dict[str, Any]]: ...

    def query(self, direction: str, node: str) -> dict[str, Any]: ...


def timeline_points(points: list[Any]) -> list[dict[str, Any]]:
    """Timeline points as plain dicts, the shape the API returns."""

    return [
        {
            "captured_at": p.captured_at,
            "escalation_paths": p.escalation_paths,
            "severity_counts": dict(p.severity_counts),
            "added": p.added,
            "removed": p.removed,
        }
        for p in points
    ]


@dataclass
class FileSource:
    path: Path

    @property
    def label(self) -> str:
        return str(self.path)

    def report(self) -> dict[str, Any]:
        from trustmesh.ingest.fixture import load_environment
        from trustmesh.reporting import build_report

        try:
            env = load_environment(self.path)
        except FileNotFoundError:
            raise SourceError(f"no such file: {self.path}") from None
        except (ValueError, OSError) as exc:
            raise SourceError(f"could not load {self.path}: {exc}") from None
        return build_report(env)

    def timeline(self, scenario: str) -> list[dict[str, Any]]:
        from trustmesh.snapshots import HISTORIES, build_timeline

        builder = HISTORIES.get(scenario)
        if builder is None:
            return []
        return timeline_points(build_timeline(builder()))

    def query(self, direction: str, node: str) -> dict[str, Any]:
        from trustmesh.graph import build_graph
        from trustmesh.ingest.fixture import load_environment
        from trustmesh.reach.analyzer import admin_ids
        from trustmesh.reach.query import (
            Direction,
            UnknownNode,
            reach_to_dict,
            resolve_node,
            run_query,
        )

        env = load_environment(self.path)
        graph = build_graph(env)
        admins = admin_ids(env)
        try:
            node_id = resolve_node(graph, node)
        except UnknownNode as exc:
            raise SourceError(str(exc.args[0])) from None
        mode: Direction = "who-can-reach" if direction == "who-can-reach" else "what-can"
        return reach_to_dict(
            run_query(graph, mode, node_id, lambda n: n in admins), graph
        )


@dataclass
class StaticSource:
    """A report already in memory, for tests and embedding."""

    payload: dict[str, Any]
    points: list[dict[str, Any]] | None = None
    label: str = "in memory"

    def report(self) -> dict[str, Any]:
        return self.payload

    def timeline(self, scenario: str) -> list[dict[str, Any]]:
        return list(self.points or [])

    def query(self, direction: str, node: str) -> dict[str, Any]:
        raise SourceError("queries need an environment file or an API")


@dataclass
class ApiSource:
    base_url: str
    environment_id: str
    api_key: str | None = None
    timeout: float = 30.0

    def __post_init__(self) -> None:
        parsed = urllib.parse.urlparse(self.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise SourceError(f"not an http(s) URL: {self.base_url}")
        self.base_url = self.base_url.rstrip("/")

    @property
    def label(self) -> str:
        return f"{self.base_url} ({self.environment_id})"

    def _get(self, path: str) -> Any:
        request = urllib.request.Request(self.base_url + path, method="GET")
        request.add_header("Accept", "application/json")
        if self.api_key:
            request.add_header("X-API-Key", self.api_key)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read() or b"null")
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                raise SourceError(
                    "the API refused the request (401): pass --api-key or set TRUSTMESH_API_KEY"
                ) from None
            if exc.code == 404:
                raise SourceError(f"not found (404): {path}") from None
            raise SourceError(f"the API answered {exc.code} for {path}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise SourceError(f"could not reach {self.base_url}: {reason}") from None
        except json.JSONDecodeError:
            raise SourceError(f"{path} did not return JSON") from None

    def report(self) -> dict[str, Any]:
        env = urllib.parse.quote(self.environment_id, safe="")
        payload = self._get(f"/environments/{env}/report")
        if not isinstance(payload, dict) or "findings" not in payload:
            raise SourceError("the API returned something that is not a report")
        return payload

    def query(self, direction: str, node: str) -> dict[str, Any]:
        env = urllib.parse.quote(self.environment_id, safe="")
        key = "target" if direction == "who-can-reach" else "source"
        payload = self._get(
            f"/environments/{env}/query/reach?{urllib.parse.urlencode({key: node})}"
        )
        if not isinstance(payload, dict) or "hits" not in payload:
            raise SourceError("the API returned something that is not a query result")
        return payload

    def timeline(self, scenario: str) -> list[dict[str, Any]]:
        try:
            payload = self._get(f"/timelines/{urllib.parse.quote(scenario, safe='')}")
        except SourceError:
            return []
        points = payload.get("points", []) if isinstance(payload, dict) else []
        return [p for p in points if isinstance(p, dict)]
