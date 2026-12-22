"""Splunk HTTP Event Collector (HEC) events and delivery.

Each finding is one HEC event whose ``event`` is the OCSF Detection Finding, so
Splunk's OCSF add-ons and the CIM mappings see the same fields as any other
OCSF source. :func:`push_hec` posts the events in batches to
``<url>/services/collector/event`` with ``Authorization: Splunk <token>``. The
token is passed in by the caller (the CLI reads it from an environment
variable) and is never logged.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from trustmesh.formats.common import now_utc
from trustmesh.formats.ocsf import to_ocsf

BATCH = 100


class HecError(RuntimeError):
    pass


def hec_events(
    report: dict[str, Any],
    *,
    source: str = "trustmesh",
    sourcetype: str = "ocsf:detection_finding",
    index: str | None = None,
    host: str | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    moment = now_utc(now)
    events = []
    for event in to_ocsf(report, now=moment):
        item: dict[str, Any] = {
            "time": round(moment.timestamp(), 3),
            "source": source,
            "sourcetype": sourcetype,
            "event": event,
        }
        if index:
            item["index"] = index
        if host:
            item["host"] = host
        events.append(item)
    return events


def push_hec(
    events: list[dict[str, Any]], *, url: str, token: str, client: Any = None
) -> int:
    """Send events to HEC; returns how many were accepted."""

    import httpx

    if not url.startswith(("https://", "http://")):
        raise HecError("the HEC URL must be http(s)")
    endpoint = url.rstrip("/")
    if not endpoint.endswith("/services/collector/event"):
        endpoint += "/services/collector/event"
    own = client is None
    http = client or httpx.Client(timeout=15.0, follow_redirects=False)
    sent = 0
    try:
        for start in range(0, len(events), BATCH):
            batch = events[start : start + BATCH]
            body = "\n".join(json.dumps(e, sort_keys=True) for e in batch)
            try:
                response = http.post(
                    endpoint,
                    content=body.encode("utf-8"),
                    headers={
                        "Authorization": f"Splunk {token}",
                        "Content-Type": "application/json",
                    },
                )
            except httpx.HTTPError as exc:
                raise HecError(f"HEC delivery failed: {type(exc).__name__}") from exc
            if response.status_code != 200:
                raise HecError(f"HEC rejected the batch: HTTP {response.status_code}")
            sent += len(batch)
    finally:
        if own:
            http.close()
    return sent
