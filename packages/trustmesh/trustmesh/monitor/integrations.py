"""Alert integrations: Slack, Microsoft Teams, PagerDuty, Jira and a signed webhook.

Each integration is a :class:`~trustmesh.monitor.notify.Notifier` built from a
config dict (its secrets decrypted only for the call) and an optional
``httpx.Client``, so tests drive every one through ``httpx.MockTransport``.

- **Slack**: an incoming-webhook URL; the message is Block Kit.
- **Teams**: an incoming-webhook (or Workflows) URL; the message is an Adaptive
  Card.
- **PagerDuty**: an Events API v2 routing key; one ``trigger`` per new path, with
  the finding's fingerprint as ``dedup_key`` so PagerDuty folds repeats.
- **Jira**: one issue per new path (``POST /rest/api/2/issue``), labelled with
  the fingerprint. Basic auth (email and API token) or a bearer token.
- **Webhook**: the alert JSON, signed with HMAC-SHA256 over
  ``"<timestamp>.<body>"``. Receivers check ``X-TrustMesh-Signature:
  sha256=<hex>`` with :func:`verify_signature` and reject old timestamps.

Destination URLs must be ``https`` and may not name a loopback, private,
link-local or metadata address (a tenant-supplied URL would otherwise let the
server reach internal endpoints). ``TRUSTMESH_ALLOW_PRIVATE_WEBHOOKS=1`` lifts
both rules for a lab.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from trustmesh.monitor.drift import DriftAlert, PathSummary

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SIGNATURE_HEADER = "X-TrustMesh-Signature"
TIMESTAMP_HEADER = "X-TrustMesh-Timestamp"
PAGERDUTY_URL = "https://events.pagerduty.com/v2/enqueue"
_PD_SEVERITY = {
    "critical": "critical",
    "high": "error",
    "medium": "warning",
    "low": "info",
}


class IntegrationError(RuntimeError):
    """A bad integration config, a refused URL, or a failed delivery."""


@dataclass(frozen=True)
class Field:
    name: str
    secret: bool = False
    required: bool = True
    url: bool = False


KINDS: dict[str, tuple[Field, ...]] = {
    "slack": (Field("webhook_url", secret=True, url=True),),
    "teams": (Field("webhook_url", secret=True, url=True),),
    "pagerduty": (
        Field("routing_key", secret=True),
        Field("url", required=False, url=True),
    ),
    "jira": (
        Field("url", url=True),
        Field("project"),
        Field("api_token", secret=True),
        Field("email", required=False),
        Field("issue_type", required=False),
    ),
    "webhook": (Field("url", url=True), Field("secret", secret=True)),
}


def _private_allowed() -> bool:
    return os.environ.get("TRUSTMESH_ALLOW_PRIVATE_WEBHOOKS", "") == "1"


def check_url(url: str) -> str:
    """Refuse non-https URLs and ones that name an internal address."""

    parsed = urlparse(url)
    if not parsed.hostname:
        raise IntegrationError(f"not a URL: {url!r}")
    if _private_allowed():
        if parsed.scheme not in ("http", "https"):
            raise IntegrationError("a destination must be an http(s) URL")
        return url
    if parsed.scheme != "https":
        raise IntegrationError("a destination must be an https URL")
    host = parsed.hostname.lower().rstrip(".")
    if host == "localhost" or host.endswith((".localhost", ".internal", ".local")):
        raise IntegrationError(f"refusing an internal destination: {host}")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return url
    if _internal(address):
        raise IntegrationError(f"refusing an internal destination: {host}")
    return url


def _internal(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    )


# Indirection so tests resolve without the network.
_resolve: Callable[..., list[Any]] = socket.getaddrinfo


def check_resolved(url: str) -> None:
    """Refuse a host name that resolves to an internal address (DNS rebinding)."""

    if _private_allowed():
        return
    parsed = urlparse(check_url(url))
    host = parsed.hostname or ""
    try:
        infos = _resolve(host, parsed.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise IntegrationError(f"cannot resolve {host}") from exc
    for info in infos:
        literal = str(info[4][0]).split("%", 1)[0]
        if _internal(ipaddress.ip_address(literal)):
            raise IntegrationError(
                f"refusing an internal destination: {host} is {literal}"
            )


def validate_config(kind: str, config: dict[str, Any]) -> dict[str, Any]:
    """Check a config against its kind; returns it with only known string fields."""

    fields = KINDS.get(kind)
    if fields is None:
        raise IntegrationError(f"unknown integration kind {kind!r} ({'|'.join(KINDS)})")
    known = {f.name for f in fields}
    unknown = sorted(set(config) - known)
    if unknown:
        raise IntegrationError(f"unknown {kind} settings: {', '.join(unknown)}")
    clean: dict[str, Any] = {}
    for field in fields:
        value = config.get(field.name)
        if value in (None, ""):
            if field.required:
                raise IntegrationError(f"{kind} needs {field.name}")
            continue
        if not isinstance(value, str):
            raise IntegrationError(f"{kind} {field.name} must be a string")
        clean[field.name] = check_url(value) if field.url else value
    return clean


def redact(kind: str, config: dict[str, Any]) -> dict[str, Any]:
    """The config with every secret field masked, for listing."""

    secret = {f.name for f in KINDS.get(kind, ()) if f.secret}
    return {k: ("********" if k in secret else v) for k, v in config.items()}


def sign(secret: str, timestamp: str, body: bytes) -> str:
    digest = hmac.new(
        secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, hashlib.sha256
    ).hexdigest()
    return f"sha256={digest}"


def verify_signature(
    secret: str,
    timestamp: str,
    body: bytes,
    signature: str,
    *,
    tolerance: int = 300,
    now: float | None = None,
) -> bool:
    """Check a webhook signature and that its timestamp is within ``tolerance`` s."""

    try:
        age = abs((time.time() if now is None else now) - int(timestamp))
    except ValueError:
        return False
    if age > tolerance:
        return False
    return hmac.compare_digest(sign(secret, timestamp, body), signature)


def _headline(alert: DriftAlert) -> str:
    count = len(alert.new_paths)
    return (
        f"TrustMesh: {count} new escalation {'path' if count == 1 else 'paths'} in "
        f"{alert.environment_id} (max severity {alert.max_new_severity})"
    )


def _path_line(path: PathSummary) -> str:
    return (
        f"{path.severity.upper()} {path.risk_score:.1f}: {path.source} -> {path.target}"
    )


class _HttpNotifier:
    def __init__(self, config: dict[str, Any], client: Any = None) -> None:
        self.config = config
        self._client = client

    def _post(self, url: str, **kwargs: Any) -> Any:
        import httpx

        if self._client is None:
            # A caller-supplied client (tests, a proxy) owns its own routing.
            check_resolved(url)
        client = self._client or httpx.Client(timeout=10.0, follow_redirects=False)
        try:
            response = client.post(url, **kwargs)
        except httpx.HTTPError as exc:
            raise IntegrationError(f"delivery failed: {type(exc).__name__}") from exc
        finally:
            if self._client is None:
                client.close()
        if response.status_code >= 300:
            raise IntegrationError(f"delivery failed: HTTP {response.status_code}")
        return response

    def notify(self, alert: DriftAlert) -> None:  # pragma: no cover - overridden
        raise NotImplementedError


class SlackNotifier(_HttpNotifier):
    def payload(self, alert: DriftAlert) -> dict[str, Any]:
        blocks: list[dict[str, Any]] = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": _headline(alert)[:150]},
            }
        ]
        for path in alert.new_paths[:20]:
            blocks.append(
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"*{path.severity.upper()}* {path.risk_score:.1f}  "
                        f"`{path.source}` -> `{path.target}`\n"
                        f"{', '.join(path.techniques)}  ({path.finding_id})",
                    },
                }
            )
        if len(alert.new_paths) > 20:
            blocks.append(
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": f"and {len(alert.new_paths) - 20} more",
                        }
                    ],
                }
            )
        return {"text": _headline(alert), "blocks": blocks}

    def notify(self, alert: DriftAlert) -> None:
        self._post(self.config["webhook_url"], json=self.payload(alert))


class TeamsNotifier(_HttpNotifier):
    def payload(self, alert: DriftAlert) -> dict[str, Any]:
        body: list[dict[str, Any]] = [
            {
                "type": "TextBlock",
                "size": "Medium",
                "weight": "Bolder",
                "text": _headline(alert),
                "wrap": True,
            }
        ]
        body += [
            {"type": "TextBlock", "text": _path_line(p), "wrap": True}
            for p in alert.new_paths[:20]
        ]
        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": body,
                    },
                }
            ],
        }

    def notify(self, alert: DriftAlert) -> None:
        self._post(self.config["webhook_url"], json=self.payload(alert))


class PagerDutyNotifier(_HttpNotifier):
    def event(self, alert: DriftAlert, path: PathSummary) -> dict[str, Any]:
        return {
            "routing_key": self.config["routing_key"],
            "event_action": "trigger",
            "dedup_key": path.fingerprint,
            "payload": {
                "summary": f"TrustMesh {path.severity} escalation: {path.source} -> "
                f"{path.target} ({alert.environment_id})"[:1024],
                "source": alert.environment_id,
                "severity": _PD_SEVERITY.get(path.severity, "warning"),
                "component": "iam",
                "class": "privilege-escalation",
                "custom_details": path.to_dict(),
            },
        }

    def notify(self, alert: DriftAlert) -> None:
        url = self.config.get("url") or PAGERDUTY_URL
        for path in alert.new_paths:
            self._post(url, json=self.event(alert, path))


class JiraNotifier(_HttpNotifier):
    def issue(self, alert: DriftAlert, path: PathSummary) -> dict[str, Any]:
        return {
            "fields": {
                "project": {"key": self.config["project"]},
                "issuetype": {"name": self.config.get("issue_type") or "Bug"},
                "summary": f"[TrustMesh] {path.severity}: {path.source} can escalate "
                f"to {path.target}"[:250],
                "description": (
                    f"Environment: {alert.environment_id}\n"
                    f"Finding: {path.finding_id} (fingerprint {path.fingerprint})\n"
                    f"Risk: {path.risk_score:.1f} ({path.severity})\n"
                    f"Techniques: {', '.join(path.techniques)}\n\n"
                    f"Run 'trustmesh explain' on the environment for the full path."
                ),
                "labels": ["trustmesh", f"trustmesh-{path.fingerprint[:16]}"],
            }
        }

    def _auth(self) -> dict[str, Any]:
        token = self.config["api_token"]
        email = self.config.get("email")
        if email:
            return {"auth": (email, token)}
        return {"headers": {"Authorization": f"Bearer {token}"}}

    def notify(self, alert: DriftAlert) -> None:
        url = self.config["url"].rstrip("/") + "/rest/api/2/issue"
        for path in alert.new_paths:
            self._post(url, json=self.issue(alert, path), **self._auth())


class SignedWebhookNotifier(_HttpNotifier):
    def __init__(
        self,
        config: dict[str, Any],
        client: Any = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        super().__init__(config, client)
        self._clock = clock

    def notify(self, alert: DriftAlert) -> None:
        body = json.dumps({"text": _headline(alert), "alert": alert.to_dict()}).encode(
            "utf-8"
        )
        timestamp = str(int(self._clock()))
        self._post(
            self.config["url"],
            content=body,
            headers={
                "Content-Type": "application/json",
                TIMESTAMP_HEADER: timestamp,
                SIGNATURE_HEADER: sign(self.config["secret"], timestamp, body),
            },
        )


NOTIFIERS: dict[str, type[_HttpNotifier]] = {
    "slack": SlackNotifier,
    "teams": TeamsNotifier,
    "pagerduty": PagerDutyNotifier,
    "jira": JiraNotifier,
    "webhook": SignedWebhookNotifier,
}


def build_notifier(
    kind: str, config: dict[str, Any], client: Any = None
) -> _HttpNotifier:
    validate_config(kind, config)
    return NOTIFIERS[kind](config, client)


def sample_alert(environment_id: str = "trustmesh-test") -> DriftAlert:
    """A harmless alert for ``integrations test``."""

    return DriftAlert(
        environment_id=environment_id,
        new_paths=[
            PathSummary(
                finding_id="tm-test000000",
                fingerprint="0" * 64,
                severity="low",
                risk_score=0.0,
                source="test-source",
                target="test-target",
                techniques=("test",),
            )
        ],
        total_paths=1,
    )
