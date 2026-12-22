"""Every notifier through httpx.MockTransport, URL guards, configs, signatures."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from trustmesh.monitor import integrations
from trustmesh.monitor.drift import DriftAlert, PathSummary
from trustmesh.monitor.integrations import (
    PAGERDUTY_URL,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    IntegrationError,
    build_notifier,
    check_resolved,
    check_url,
    redact,
    sample_alert,
    sign,
    validate_config,
    verify_signature,
)


def public_resolver(host: str, port: int, **_: Any) -> list[Any]:
    return [(2, 1, 6, "", ("93.184.215.14", port))]


def _path(n: int, severity: str = "critical") -> PathSummary:
    return PathSummary(
        finding_id=f"tm-{n:010d}",
        fingerprint=f"{n:064x}",
        severity=severity,
        risk_score=90.0,
        source=f"arn:aws:iam::1:user/u{n}",
        target="arn:aws:iam::1:role/admin",
        techniques=("sts-assume-role",),
    )


def _alert(count: int = 2) -> DriftAlert:
    return DriftAlert(
        "prod", new_paths=[_path(i) for i in range(count)], total_paths=count
    )


class Recorder:
    def __init__(self, status: int = 200) -> None:
        self.requests: list[httpx.Request] = []
        self.status = status

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self.status, json={"ok": True})

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))

    def bodies(self) -> list[Any]:
        return [json.loads(r.content) for r in self.requests]


def test_slack_block_kit() -> None:
    rec = Recorder()
    build_notifier(
        "slack", {"webhook_url": "https://hooks.slack.com/x"}, rec.client()
    ).notify(_alert(25))
    (body,) = rec.bodies()
    assert body["text"].startswith("TrustMesh: 25 new escalation paths in prod")
    assert body["blocks"][0]["type"] == "header"
    assert len([b for b in body["blocks"] if b["type"] == "section"]) == 20
    assert body["blocks"][-1]["elements"][0]["text"] == "and 5 more"


def test_teams_adaptive_card() -> None:
    rec = Recorder()
    build_notifier(
        "teams", {"webhook_url": "https://example.webhook.office.com/x"}, rec.client()
    ).notify(_alert(1))
    card = rec.bodies()[0]["attachments"][0]
    assert card["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert "1 new escalation path in prod" in card["content"]["body"][0]["text"]


def test_pagerduty_one_event_per_path() -> None:
    rec = Recorder(status=202)
    build_notifier("pagerduty", {"routing_key": "R" * 32}, rec.client()).notify(_alert(2))
    assert [str(r.url) for r in rec.requests] == [PAGERDUTY_URL] * 2
    events = rec.bodies()
    assert {e["dedup_key"] for e in events} == {f"{0:064x}", f"{1:064x}"}
    assert events[0]["payload"]["severity"] == "critical"
    assert events[0]["event_action"] == "trigger"


def test_jira_basic_and_bearer() -> None:
    rec = Recorder(status=201)
    config = {
        "url": "https://acme.atlassian.net/",
        "project": "SEC",
        "api_token": "t",
        "email": "a@b.c",
    }
    build_notifier("jira", config, rec.client()).notify(_alert(1))
    request = rec.requests[0]
    assert str(request.url) == "https://acme.atlassian.net/rest/api/2/issue"
    assert request.headers["authorization"].startswith("Basic ")
    fields = rec.bodies()[0]["fields"]
    assert fields["project"] == {"key": "SEC"}
    assert fields["issuetype"] == {"name": "Bug"}
    assert f"trustmesh-{0:016x}" in fields["labels"]
    rec = Recorder(status=201)
    bearer = {
        "url": "https://jira.acme.example",
        "project": "SEC",
        "api_token": "pat",
        "issue_type": "Task",
    }
    build_notifier("jira", bearer, rec.client()).notify(_alert(1))
    assert rec.requests[0].headers["authorization"] == "Bearer pat"
    assert rec.bodies()[0]["fields"]["issuetype"] == {"name": "Task"}


def test_signed_webhook_verifies() -> None:
    rec = Recorder()
    notifier = build_notifier(
        "webhook", {"url": "https://receiver.example/tm", "secret": "s3"}, rec.client()
    )
    notifier._clock = lambda: 1_700_000_000.0  # type: ignore[attr-defined]
    notifier.notify(_alert(1))
    request = rec.requests[0]
    timestamp = request.headers[TIMESTAMP_HEADER]
    signature = request.headers[SIGNATURE_HEADER]
    assert timestamp == "1700000000"
    assert verify_signature(
        "s3", timestamp, request.content, signature, now=1_700_000_100
    )
    assert not verify_signature(
        "s3", timestamp, request.content + b" ", signature, now=1_700_000_100
    )
    assert not verify_signature(
        "other", timestamp, request.content, signature, now=1_700_000_100
    )
    assert not verify_signature(
        "s3", timestamp, request.content, signature, now=1_700_009_999
    )
    assert not verify_signature("s3", "soon", request.content, signature)
    assert signature == sign("s3", timestamp, request.content)


def test_delivery_failures() -> None:
    rec = Recorder(status=500)
    with pytest.raises(IntegrationError, match="HTTP 500"):
        build_notifier(
            "slack", {"webhook_url": "https://hooks.slack.com/x"}, rec.client()
        ).notify(_alert())

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    client = httpx.Client(transport=httpx.MockTransport(boom))
    with pytest.raises(IntegrationError, match="ConnectError"):
        build_notifier(
            "slack", {"webhook_url": "https://hooks.slack.com/x"}, client
        ).notify(_alert())


def test_default_client_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    rec = Recorder()
    made: list[httpx.Client] = []
    real = httpx.Client

    def factory(**kwargs: Any) -> httpx.Client:
        client = real(transport=httpx.MockTransport(rec), **kwargs)
        made.append(client)
        return client

    monkeypatch.setattr(httpx, "Client", factory)
    monkeypatch.setattr(integrations, "_resolve", public_resolver)
    build_notifier("slack", {"webhook_url": "https://hooks.slack.com/x"}).notify(
        _alert(1)
    )
    assert made and made[0].is_closed and rec.requests


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.example/x",
        "https://localhost/x",
        "https://127.0.0.1/x",
        "https://10.0.0.5/x",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/x",
        "https://metadata.google.internal/x",
        "https://0.0.0.0/x",
        "not a url",
    ],
)
def test_internal_and_plain_http_urls_are_refused(url: str) -> None:
    with pytest.raises(IntegrationError):
        check_url(url)


def test_private_urls_allowed_in_a_lab(monkeypatch: pytest.MonkeyPatch) -> None:
    assert check_url("https://hooks.slack.com/x") == "https://hooks.slack.com/x"
    assert check_url("https://8.8.8.8/x") == "https://8.8.8.8/x"
    monkeypatch.setenv("TRUSTMESH_ALLOW_PRIVATE_WEBHOOKS", "1")
    assert check_url("http://127.0.0.1:8080/hook") == "http://127.0.0.1:8080/hook"
    with pytest.raises(IntegrationError, match="http"):
        check_url("ftp://127.0.0.1/x")


@pytest.mark.parametrize(
    ("kind", "config", "message"),
    [
        ("email", {}, "unknown integration kind"),
        ("slack", {}, "needs webhook_url"),
        (
            "slack",
            {"webhook_url": "https://h.example", "extra": "x"},
            "unknown slack settings",
        ),
        ("pagerduty", {"routing_key": 5}, "must be a string"),
        ("jira", {"url": "https://j.example", "project": "S"}, "needs api_token"),
    ],
)
def test_validate_config_errors(kind: str, config: dict[str, Any], message: str) -> None:
    with pytest.raises(IntegrationError, match=message):
        validate_config(kind, config)


def test_validate_and_redact() -> None:
    clean = validate_config("pagerduty", {"routing_key": "k", "url": ""})
    assert clean == {"routing_key": "k"}
    assert redact("webhook", {"url": "https://x.example", "secret": "s"}) == {
        "url": "https://x.example",
        "secret": "********",
    }
    assert sample_alert().new_paths[0].severity == "low"


def test_resolved_addresses_are_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    def resolver(*addresses: str) -> Any:
        return lambda host, port, **_: [(2, 1, 6, "", (a, port)) for a in addresses]

    monkeypatch.setattr(integrations, "_resolve", resolver("93.184.215.14"))
    check_resolved("https://hooks.example/x")
    for internal in ("10.1.2.3", "169.254.169.254", "fe80::1%eth0", "::ffff:127.0.0.1"):
        monkeypatch.setattr(integrations, "_resolve", resolver("93.184.215.14", internal))
        with pytest.raises(IntegrationError, match="internal destination"):
            check_resolved("https://rebind.example/x")

    def broken(host: str, port: int, **_: Any) -> list[Any]:
        raise OSError("no such host")

    monkeypatch.setattr(integrations, "_resolve", broken)
    with pytest.raises(IntegrationError, match="cannot resolve"):
        check_resolved("https://nowhere.example/x")
    with pytest.raises(IntegrationError, match="cannot resolve"):
        build_notifier("slack", {"webhook_url": "https://nowhere.example/x"}).notify(
            _alert(1)
        )
    monkeypatch.setenv("TRUSTMESH_ALLOW_PRIVATE_WEBHOOKS", "1")
    check_resolved("http://nowhere.example/x")
