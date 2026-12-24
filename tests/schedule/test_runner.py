"""Schedules end to end: store, claiming, runs, delivery, dedupe, API and CLI."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from trustmesh.ingest.fixture import load_environment
from trustmesh.ir.models import Environment
from trustmesh.monitor import integrations
from trustmesh.schedule import runner, store
from trustmesh.schedule.secrets import SecretBox, generate_key
from trustmesh.store.db import Database
from trustmesh.store.repo import save_environment

ROOT = Path(__file__).resolve().parents[2]
STARTER = load_environment(ROOT / "scenarios" / "starter-org" / "environment.json")
T0 = datetime(2026, 12, 22, 10, 0, tzinfo=UTC)
KEY = generate_key()
SLACK = {"webhook_url": "https://hooks.slack.com/services/T/B/X"}


def _quiet(env: Environment) -> Environment:
    """The starter org with nothing that grants escalation (no attached policies)."""

    identities = [
        i.model_copy(update={"attached_policy_ids": [], "inline_policies": []})
        for i in env.identities
    ]
    return env.model_copy(update={"identities": identities})


class Hooks:
    def __init__(self, status: int = 200) -> None:
        self.requests: list[httpx.Request] = []
        self.status = status

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self.status)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))


@pytest.fixture
def db(tmp_path: Path) -> Database:
    return Database(url=f"sqlite:///{tmp_path / 'tm.db'}")


@pytest.fixture
def box() -> SecretBox:
    return SecretBox([KEY])


def _setup(db: Database, box: SecretBox, **integration: Any) -> tuple[str, str]:
    save_environment(db, _quiet(STARTER), "acme")
    schedule = store.create_schedule(
        db, tenant="acme", environment_id=STARTER.environment_id, cron="@hourly", now=T0
    )
    item = store.create_integration(
        db, box, tenant="acme", kind="slack", name="sec", config=SLACK, **integration
    )
    return schedule["id"], item["id"]


def test_store_crud_and_tenant_isolation(db: Database) -> None:
    created = store.create_schedule(
        db, tenant="acme", environment_id="e1", cron="*/5 * * * *", now=T0, name="five"
    )
    assert created["next_run_at"] == "2026-12-22T10:05:00+00:00"
    assert created["source"] == {"kind": "environment"}
    assert store.get_schedule(db, created["id"], "other") is None
    assert [s["id"] for s in store.list_schedules(db, "acme")] == [created["id"]]
    assert store.list_schedules(db, "other") == []
    updated = store.update_schedule(
        db, created["id"], "acme", cron="@daily", enabled=False, now=T0
    )
    assert updated is not None and updated["cron"] == "@daily" and not updated["enabled"]
    assert store.update_schedule(db, created["id"], "other", name="x") is None
    assert not store.delete_schedule(db, created["id"], "other")
    assert store.delete_schedule(db, created["id"], "acme")
    assert store.get_schedule(db, created["id"], None) is None


def test_source_and_severity_validation(db: Database, box: SecretBox) -> None:
    with pytest.raises(store.ScheduleError, match="unknown source kind"):
        store.create_schedule(
            db, tenant="t", environment_id="e", cron="@daily", source={"kind": "gcp"}
        )
    with pytest.raises(store.ScheduleError, match="unknown source settings"):
        store.create_schedule(
            db,
            tenant="t",
            environment_id="e",
            cron="@daily",
            source={"kind": "environment", "profile": "x"},
        )
    aws = store.create_schedule(
        db,
        tenant="t",
        environment_id="e",
        cron="@daily",
        source={"kind": "aws", "region": "us-east-1"},
    )
    assert aws["source"] == {"kind": "aws", "region": "us-east-1"}
    with pytest.raises(store.ScheduleError, match="min_severity"):
        store.create_integration(
            db,
            box,
            tenant="t",
            kind="slack",
            name="n",
            config=SLACK,
            min_severity="urgent",
        )
    with pytest.raises(store.ScheduleError, match="renotify_days"):
        store.create_integration(
            db, box, tenant="t", kind="slack", name="n", config=SLACK, renotify_days=-1
        )


def test_integration_secrets_are_encrypted_and_masked(
    db: Database, box: SecretBox
) -> None:
    item = store.create_integration(
        db,
        box,
        tenant="acme",
        kind="jira",
        name="j",
        config={
            "url": "https://acme.atlassian.net",
            "project": "SEC",
            "api_token": "tok-123",
        },
    )
    assert item["config"] == {
        "url": "https://acme.atlassian.net",
        "project": "SEC",
        "api_token": "********",
    }
    raw = (
        db.engine.connect()
        .exec_driver_sql("select settings, secret from integrations")
        .one()
    )
    assert "tok-123" not in raw[0] and "tok-123" not in raw[1]
    (config,) = store.integration_configs(db, box, "acme")
    assert config["config"]["api_token"] == "tok-123"
    assert store.integration_configs(db, box, "other") == []
    new_key = generate_key()
    assert store.rotate_secrets(db, SecretBox([new_key, KEY])) == 1
    assert (
        store.integration_configs(db, SecretBox([new_key]), "acme")[0]["config"][
            "api_token"
        ]
        == "tok-123"
    )
    assert not store.delete_integration(db, item["id"], "other")
    assert store.delete_integration(db, item["id"], "acme")
    assert store.list_integrations(db, "acme") == []


def test_claim_due_is_atomic(db: Database) -> None:
    item = store.create_schedule(
        db, tenant="t", environment_id="e", cron="@hourly", now=T0
    )
    assert store.claim_due(db, T0) == []
    due = T0 + timedelta(hours=1)
    assert store.claim_due(db, due) == [item["id"]]
    assert store.claim_due(db, due) == []  # a second scheduler gets nothing
    assert (
        store.get_schedule(db, item["id"], None)["next_run_at"]
        == "2026-12-22T12:00:00+00:00"
    )
    store.update_schedule(db, item["id"], None, enabled=False)
    assert store.claim_due(db, T0 + timedelta(days=1)) == []


def test_baseline_then_new_paths_alert_once(db: Database, box: SecretBox) -> None:
    schedule_id, integration_id = _setup(db, box)
    hooks = Hooks()
    first = runner.run_schedule(db, schedule_id, now=T0, box=box, client=hooks.client())
    assert first.baseline and first.status == "ok" and not hooks.requests
    save_environment(db, STARTER, "acme")
    second = runner.run_schedule(db, schedule_id, now=T0, box=box, client=hooks.client())
    assert second.new > 0 and second.status == "ok"
    assert len(hooks.requests) == 1
    (delivery,) = second.deliveries
    assert delivery.sent >= 1 and delivery.integration_id == integration_id
    text = json.loads(hooks.requests[0].content)["text"]
    assert "new escalation" in text
    third = runner.run_schedule(db, schedule_id, now=T0, box=box, client=hooks.client())
    assert third.new == 0 and len(hooks.requests) == 1
    summary = store.get_schedule(db, schedule_id, "acme")
    assert summary["last_status"] == "ok" and summary["last_summary"]["new"] == 0
    assert store.list_integrations(db, "acme")[0]["last_delivery_at"]


def test_resolved_paths_and_ledger_expiry(db: Database, box: SecretBox) -> None:
    schedule_id, integration_id = _setup(db, box, renotify_days=7, min_severity="low")
    runner.run_schedule(db, schedule_id, now=T0, box=box)
    save_environment(db, STARTER, "acme")
    hooks = Hooks()
    sent = runner.run_schedule(db, schedule_id, now=T0, box=box, client=hooks.client())
    count = sent.deliveries[0].sent
    save_environment(db, _quiet(STARTER), "acme")
    resolved = runner.run_schedule(
        db, schedule_id, now=T0, box=box, client=hooks.client()
    )
    assert resolved.resolved == sent.total
    # Reappearing within the window: the ledger skips it.
    save_environment(db, STARTER, "acme")
    again = runner.run_schedule(
        db, schedule_id, now=T0 + timedelta(days=1), box=box, client=hooks.client()
    )
    assert (
        again.new == count
        and again.deliveries[0].sent == 0
        and again.deliveries[0].skipped == count
    )
    # After renotify_days it is sent once more.
    save_environment(db, _quiet(STARTER), "acme")
    runner.run_schedule(db, schedule_id, now=T0 + timedelta(days=9), box=box)
    save_environment(db, STARTER, "acme")
    later = runner.run_schedule(
        db, schedule_id, now=T0 + timedelta(days=9), box=box, client=hooks.client()
    )
    assert later.deliveries[0].sent == count
    assert store.already_notified(db, integration_id, "f" * 64, 0, T0) is False


def test_renotify_zero_never_resends(db: Database, box: SecretBox) -> None:
    schedule_id, integration_id = _setup(db, box, renotify_days=0, min_severity="low")
    runner.run_schedule(db, schedule_id, now=T0, box=box)
    save_environment(db, STARTER, "acme")
    hooks = Hooks()
    runner.run_schedule(db, schedule_id, now=T0, box=box, client=hooks.client())
    assert len(hooks.requests) == 1
    with db.engine.connect() as connection:
        fingerprint = (
            connection.exec_driver_sql("select fingerprint from notifications")
            .scalars()
            .first()
        )
    assert fingerprint
    assert store.already_notified(
        db, integration_id, fingerprint, 0, T0 + timedelta(days=999)
    )


def test_severity_floor_skips_and_failures_are_partial(
    db: Database, box: SecretBox
) -> None:
    schedule_id, _ = _setup(db, box, min_severity="critical")
    store.create_integration(
        db, box, tenant="acme", kind="pagerduty", name="pd", config={"routing_key": "r"}
    )
    runner.run_schedule(db, schedule_id, now=T0, box=box)
    save_environment(db, STARTER, "acme")
    hooks = Hooks(status=500)
    result = runner.run_schedule(db, schedule_id, now=T0, box=box, client=hooks.client())
    assert result.status == "partial"
    assert all(
        d.error == "delivery failed: HTTP 500"
        for d in result.deliveries
        if d.sent == 0 and d.error
    )
    listed = {i["kind"]: i for i in store.list_integrations(db, "acme")}
    assert listed["pagerduty"]["last_error"] == "delivery failed: HTTP 500"
    assert "HTTP 500" in store.get_schedule(db, schedule_id, "acme")["last_error"]


def test_run_errors(
    db: Database, box: SecretBox, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = store.create_schedule(
        db, tenant="acme", environment_id="nope", cron="@daily"
    )
    result = runner.run_schedule(db, missing["id"], box=box)
    assert result.status == "error" and "not found" in (result.error or "")
    with pytest.raises(store.ScheduleError, match="not found"):
        runner.run_schedule(db, "missing-id", box=box)
    live = store.create_schedule(
        db,
        tenant="acme",
        environment_id=STARTER.environment_id,
        cron="@daily",
        source={"kind": "aws"},
    )
    assert "live sources are disabled" in (
        runner.run_schedule(db, live["id"]).error or ""
    )
    monkeypatch.setenv(runner.LIVE_SOURCES_ENV, "1")
    seen: list[dict[str, Any]] = []

    def ingest(source: dict[str, Any], environment_id: str) -> Environment:
        seen.append(source)
        return STARTER

    ok = runner.run_schedule(db, live["id"], box=box, ingest=ingest)
    assert ok.status == "ok" and ok.baseline and seen == [{"kind": "aws"}]
    from trustmesh.store.repo import load_environment as stored

    assert stored(db, STARTER.environment_id, "acme") is not None


def test_missing_secret_key_is_an_error(
    db: Database, box: SecretBox, monkeypatch: pytest.MonkeyPatch
) -> None:
    schedule_id, _ = _setup(db, box)
    runner.run_schedule(db, schedule_id, now=T0, box=box)
    save_environment(db, STARTER, "acme")
    monkeypatch.delenv("TRUSTMESH_SECRET_KEY", raising=False)
    result = runner.run_schedule(db, schedule_id, now=T0)
    assert result.status == "error" and "no secret key" in (result.error or "")


def test_run_due_and_serve(
    db: Database, box: SecretBox, monkeypatch: pytest.MonkeyPatch
) -> None:
    schedule_id, _ = _setup(db, box)
    monkeypatch.setenv("TRUSTMESH_SECRET_KEY", KEY)
    results = runner.run_due(db, now=T0 + timedelta(hours=1))
    assert [r.schedule_id for r in results] == [schedule_id]
    seen: list[int] = []
    ticks = runner.serve(
        db, interval=0.01, on_results=lambda r: seen.append(len(r)), max_ticks=2
    )
    # serve uses the real clock: the first tick may claim the overdue run, the next finds none.
    assert ticks == 2 and seen[1] == 0 and seen[0] <= 1
    stop = threading.Event()
    stop.set()
    assert runner.serve(db, stop=stop) == 0


@pytest.fixture
def api(db: Database, monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, Hooks]:
    from trustmesh.api.app import create_app

    monkeypatch.setenv("TRUSTMESH_SECRET_KEY", KEY)
    app = create_app(db=db, synchronous=True)
    hooks = Hooks()
    app.state.integration_client = hooks.client()
    save_environment(db, _quiet(STARTER), "default")
    return TestClient(app), hooks


def test_api_schedules(
    api: tuple[TestClient, Hooks], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _ = api
    env_id = STARTER.environment_id
    created = client.post("/schedules", json={"environment_id": env_id, "cron": "@daily"})
    assert created.status_code == 201
    schedule_id = created.json()["id"]
    assert client.get("/schedules").json()["schedules"][0]["id"] == schedule_id
    assert client.get(f"/schedules/{schedule_id}").json()["cron"] == "@daily"
    assert (
        client.patch(f"/schedules/{schedule_id}", json={"enabled": False}).json()[
            "enabled"
        ]
        is False
    )
    assert (
        client.patch(f"/schedules/{schedule_id}", json={"cron": "bad"}).status_code == 422
    )
    assert client.patch("/schedules/nope", json={"name": "x"}).status_code == 404
    run = client.post(f"/schedules/{schedule_id}/run").json()
    assert run["status"] == "ok" and run["baseline"]
    assert client.post("/schedules/nope/run").status_code == 404
    assert client.get("/schedules/nope").status_code == 404
    assert (
        client.post(
            "/schedules", json={"environment_id": "nope", "cron": "@daily"}
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/schedules", json={"environment_id": env_id, "cron": "61 * * * *"}
        ).status_code
        == 422
    )
    live = {"environment_id": env_id, "cron": "@daily", "source": {"kind": "aws"}}
    assert client.post("/schedules", json=live).status_code == 422
    monkeypatch.setenv(runner.LIVE_SOURCES_ENV, "1")
    assert client.post("/schedules", json=live).status_code == 201
    assert client.delete(f"/schedules/{schedule_id}").status_code == 204
    assert client.delete(f"/schedules/{schedule_id}").status_code == 404


def test_api_integrations(
    api: tuple[TestClient, Hooks], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, hooks = api
    body = {"kind": "slack", "name": "sec", "config": SLACK}
    created = client.post("/integrations", json=body)
    assert created.status_code == 201
    assert created.json()["config"] == {"webhook_url": "********"}
    integration_id = created.json()["id"]
    assert "hooks.slack.com" not in client.get("/integrations").text
    tested = client.post(f"/integrations/{integration_id}/test").json()
    assert tested == {"ok": True, "error": None} and len(hooks.requests) == 1
    assert client.post("/integrations/nope/test").status_code == 404
    bad = {
        "kind": "slack",
        "name": "x",
        "config": {"webhook_url": "https://169.254.169.254/"},
    }
    assert client.post("/integrations", json=bad).status_code == 422
    assert client.delete(f"/integrations/{integration_id}").status_code == 204
    assert client.delete(f"/integrations/{integration_id}").status_code == 404
    monkeypatch.delenv("TRUSTMESH_SECRET_KEY")
    assert client.post("/integrations", json=body).status_code == 503


def _cli(db: Database, *args: str, env: dict[str, str] | None = None) -> tuple[int, str]:
    from trustmesh.cli.main import app

    result = CliRunner().invoke(
        app,
        [*args, "--db", db.url],
        env={"COLUMNS": "250", "NO_COLOR": "1", **(env or {})},
    )
    return result.exit_code, result.output


def test_cli_schedule_and_integrations(
    db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    save_environment(db, _quiet(STARTER), "default")
    keys = {"TRUSTMESH_SECRET_KEY": KEY}
    monkeypatch.setenv("TRUSTMESH_SECRET_KEY", KEY)
    code, out = _cli(
        db, "schedule", "add", "--env", STARTER.environment_id, "--cron", "@hourly"
    )
    assert code == 0, out
    schedule_id = out.split("added schedule ")[1].split(";")[0]
    code, out = _cli(db, "schedule", "list")
    assert code == 0 and schedule_id in out and "@hourly" in out
    code, out = _cli(db, "schedule", "run", schedule_id)
    assert code == 0 and "baseline recorded" in out
    code, out = _cli(db, "schedule", "run-due")
    assert code == 0 and "0 schedule(s) run." in out
    code, out = _cli(db, "schedule", "add", "--env", "e", "--cron", "nope")
    assert code == 2
    code, out = _cli(
        db,
        "schedule",
        "add",
        "--env",
        "e",
        "--cron",
        "@daily",
        "--source",
        "aws",
        "--region",
        "us-east-1",
    )
    assert code == 0
    code, out = _cli(
        db, "schedule", "add", "--env", "e", "--cron", "@daily", "--source", "x"
    )
    assert code == 2 and "unknown source kind" in out
    code, out = _cli(
        db,
        "integrations",
        "add",
        "slack",
        "--name",
        "sec",
        "--secret",
        "webhook_url=TM_SLACK",
        env={**keys, "TM_SLACK": SLACK["webhook_url"]},
    )
    assert code == 0, out
    integration_id = out.split("integration ")[1].strip()
    code, out = _cli(db, "integrations", "list")
    assert code == 0 and "********" in out and "hooks.slack.com" not in out
    code, out = _cli(db, "integrations", "rotate", env=keys)
    assert code == 0 and "re-encrypted 1" in out
    real_client = httpx.Client
    statuses = iter([200, 503])

    def fake_client(**kwargs: Any) -> httpx.Client:
        status = next(statuses)
        return real_client(
            transport=httpx.MockTransport(lambda r: httpx.Response(status)), **kwargs
        )

    monkeypatch.setattr(httpx, "Client", fake_client)
    monkeypatch.setattr(
        integrations,
        "_resolve",
        lambda host, port, **_: [(2, 1, 6, "", ("93.184.215.14", port))],
    )
    code, out = _cli(db, "integrations", "test", integration_id, env=keys)
    assert code == 0 and "sample alert delivered" in out
    code, out = _cli(db, "integrations", "test", integration_id, env=keys)
    assert code == 1 and "HTTP 503" in out
    code, out = _cli(db, "integrations", "test", "nope", env=keys)
    assert code == 2
    code, out = _cli(
        db,
        "integrations",
        "add",
        "slack",
        "--name",
        "x",
        "--secret",
        "webhook_url=UNSET_VAR",
        env=keys,
    )
    assert code == 2 and "not set" in out
    code, out = _cli(
        db, "integrations", "add", "slack", "--name", "x", "--set", "novalue", env=keys
    )
    assert code == 2
    code, out = _cli(
        db, "integrations", "add", "slack", "--name", "x", "--secret", "bad", env=keys
    )
    assert code == 2
    code, out = _cli(db, "integrations", "add", "email", "--name", "x", env=keys)
    assert code == 2 and "unknown integration kind" in out
    code, out = _cli(db, "integrations", "remove", integration_id)
    assert code == 0
    code, out = _cli(db, "integrations", "remove", integration_id)
    assert code == 2
    code, out = _cli(db, "schedule", "remove", schedule_id)
    assert code == 0
    code, out = _cli(db, "schedule", "remove", schedule_id)
    assert code == 2
    code, out = _cli(db, "schedule", "run", "nope")
    assert code == 2


def test_cli_key_and_missing_key(db: Database, monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.fernet import Fernet
    from typer.testing import CliRunner

    from trustmesh.cli.main import app

    out = CliRunner().invoke(app, ["integrations", "key"]).output.strip()
    Fernet(out.encode())  # a valid key
    monkeypatch.delenv("TRUSTMESH_SECRET_KEY", raising=False)
    code, text = _cli(db, "integrations", "rotate")
    assert code == 2 and "no secret key" in text


def test_cli_run_error_exit_code(db: Database) -> None:
    item = store.create_schedule(
        db, tenant="default", environment_id="missing", cron="@daily"
    )
    code, out = _cli(db, "schedule", "run", item["id"])
    assert code == 1 and "error" in out


def test_testing_an_integration_with_the_wrong_key(
    api: tuple[TestClient, Hooks], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _ = api
    body = {"kind": "slack", "name": "sec", "config": SLACK}
    integration_id = client.post("/integrations", json=body).json()["id"]
    monkeypatch.setenv("TRUSTMESH_SECRET_KEY", generate_key())
    response = client.post(f"/integrations/{integration_id}/test")
    assert response.status_code == 503


def test_aws_sources_ingest_with_the_schedule_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from trustmesh.ingest import live_aws

    calls: list[dict[str, Any]] = []

    def fake_ingest(**kwargs: Any) -> str:
        calls.append(kwargs)
        return "environment"

    monkeypatch.setattr(live_aws, "ingest_live_aws", fake_ingest)
    source = {"kind": "aws", "profile": "audit", "region": "eu-west-1"}
    assert runner._ingest_aws(source, "env-1") == "environment"
    assert calls == [
        {"profile": "audit", "region": "eu-west-1", "environment_id": "env-1"}
    ]


def test_serve_without_a_callback(db: Database) -> None:
    assert runner.serve(db, interval=0.01, max_ticks=1) == 1
