"""Notifiers that deliver a drift alert somewhere a team will see it.

Kept deliberately small and dependency-free: a console notifier for local runs and
a webhook notifier that POSTs the alert JSON (which covers Slack incoming webhooks
and most chat and ticketing systems). A notifier is any object with a
``notify(alert)`` method, so a project can add its own.
"""

from __future__ import annotations

import json
from typing import Protocol
from urllib import request

from trustmesh.monitor.drift import DriftAlert


class Notifier(Protocol):
    def notify(self, alert: DriftAlert) -> None: ...


class ConsoleNotifier:
    """Collects a human-readable line per alert (and can print them)."""

    def __init__(self) -> None:
        self.messages: list[str] = []

    def notify(self, alert: DriftAlert) -> None:
        count = len(alert.new_paths)
        header = (
            f"[{alert.max_new_severity}] {count} new escalation "
            f"{'path' if count == 1 else 'paths'} in {alert.environment_id}"
        )
        self.messages.append(header)
        for path in alert.new_paths:
            self.messages.append(
                f"  {path.severity} {path.source} -> {path.target} ({path.finding_id})"
            )


class WebhookNotifier:
    """POSTs the alert as JSON to a URL (opt-in; the only outbound call)."""

    def __init__(self, url: str, *, timeout: float = 10.0) -> None:
        self.url = url
        self.timeout = timeout

    def _payload(self, alert: DriftAlert) -> bytes:
        count = len(alert.new_paths)
        body = {
            "text": (
                f"TrustMesh: {count} new escalation "
                f"{'path' if count == 1 else 'paths'} in {alert.environment_id} "
                f"(max severity {alert.max_new_severity})"
            ),
            "alert": alert.to_dict(),
        }
        return json.dumps(body).encode("utf-8")

    def notify(self, alert: DriftAlert) -> None:
        req = request.Request(
            self.url,
            data=self._payload(alert),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        # The URL is supplied by the user via the monitor command, by design.
        with request.urlopen(req, timeout=self.timeout) as response:
            response.read()
