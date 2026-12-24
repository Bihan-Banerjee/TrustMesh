"""``trustmesh worker`` and ``trustmesh queue`` commands."""

from __future__ import annotations

from pathlib import Path

import fakeredis
import pytest
from typer.testing import CliRunner

from trustmesh.cli.main import app as cli
from trustmesh.cli.worker import redact_url
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import (
    Database,
    claim_run,
    create_run,
    finish_run,
    get_run,
    save_environment,
)
from trustmesh.worker.queue import JobMessage, RedisJobQueue


@pytest.fixture
def fake_queue(monkeypatch: pytest.MonkeyPatch) -> RedisJobQueue:
    """Point every RedisJobQueue.from_url at one shared fakeredis server."""

    server = fakeredis.FakeServer()

    def from_url(url: str, prefix: str = "trustmesh") -> RedisJobQueue:
        return RedisJobQueue(
            fakeredis.FakeRedis(server=server, decode_responses=True), prefix
        )

    monkeypatch.setattr(RedisJobQueue, "from_url", staticmethod(from_url))
    monkeypatch.setenv("TRUSTMESH_REDIS_URL", "redis://:secret@localhost:6379/0")
    return from_url("unused")


@pytest.fixture
def db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Database:
    url = f"sqlite:///{(tmp_path / 'cli.db').as_posix()}"
    monkeypatch.setenv("TRUSTMESH_DATABASE_URL", url)
    database = Database(url=url)
    save_environment(database, build_starter_org())
    return database


def test_worker_requires_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TRUSTMESH_REDIS_URL", raising=False)
    result = CliRunner().invoke(cli, ["worker", "--burst"])
    assert result.exit_code == 1
    assert "TRUSTMESH_REDIS_URL" in result.output


def test_worker_rejects_an_unknown_isolation(fake_queue: RedisJobQueue) -> None:
    result = CliRunner().invoke(cli, ["worker", "--isolation", "fork"])
    assert result.exit_code == 2


def test_worker_reports_an_unreachable_redis_without_the_password(
    fake_queue: RedisJobQueue, db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    def down(self: RedisJobQueue) -> bool:
        raise ConnectionError("refused")

    monkeypatch.setattr(RedisJobQueue, "ping", down)
    result = CliRunner().invoke(cli, ["worker", "--burst"])
    assert result.exit_code == 1
    assert "cannot reach Redis" in result.output
    assert "secret" not in result.output


def test_worker_burst_processes_the_queue(
    fake_queue: RedisJobQueue, db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTMESH_WORKER_ISOLATION", "thread")
    create_run(db, "r1", "starter-org")
    fake_queue.enqueue("r1", "starter-org", "analyze")

    result = CliRunner().invoke(cli, ["worker", "--burst", "--name", "cli-worker"])
    assert result.exit_code == 0, result.output
    assert "processed: completed 1" in result.output
    assert "secret" not in result.output
    run = get_run(db, "r1")
    assert run is not None and run["status"] == "completed"


def test_queue_status(fake_queue: RedisJobQueue) -> None:
    fake_queue.enqueue("r1", "env", "analyze")
    fake_queue.register_worker(
        "w1", {"name": "w1", "in_flight": 1, "concurrency": 2, "isolation": "process"}, 30
    )
    runner = CliRunner()
    text = runner.invoke(cli, ["queue", "status"])
    assert text.exit_code == 0, text.output
    assert "waiting" in text.output and "w1: 1/2 busy" in text.output

    as_json = runner.invoke(cli, ["queue", "status", "--json"])
    assert as_json.exit_code == 0
    assert '"waiting": 1' in as_json.output


def test_dead_letters_can_be_listed_and_requeued(
    fake_queue: RedisJobQueue, db: Database
) -> None:
    for run_id in ("dead1", "dead2"):
        create_run(db, run_id, "starter-org")
        claim_run(db, run_id, "w")
        finish_run(db, run_id, 1, "failed", error="gave up")
        fake_queue.dead_letter(JobMessage(run_id, "starter-org", "analyze"), "gave up", 3)
    fake_queue.dead_letter(JobMessage("unknown", "starter-org", "analyze"), "gave up", 3)
    runner = CliRunner()

    listed = runner.invoke(cli, ["queue", "dead"])
    assert listed.exit_code == 0 and "dead1" in listed.output

    one = runner.invoke(cli, ["queue", "requeue-dead", "--run-id", "dead1"])
    assert one.exit_code == 0 and "requeued 1" in one.output
    run = get_run(db, "dead1")
    assert run is not None and (run["status"], run["attempts"]) == ("queued", 0)
    assert fake_queue.stats().waiting == 1

    rest = runner.invoke(cli, ["queue", "requeue-dead"])
    assert rest.exit_code == 0 and "requeued 1, dropped 1 stale" in rest.output
    assert fake_queue.dead_letters() == []
    assert "no dead letters" in runner.invoke(cli, ["queue", "dead"]).output


def test_redact_url() -> None:
    assert redact_url("redis://:pw@host:6379/0") == "redis://:***@host:6379/0"
    assert redact_url("rediss://user:pw@host/1") == "rediss://user:***@host/1"
    assert redact_url("redis://host:6379") == "redis://host:6379"


def test_worker_rejects_invalid_settings(
    fake_queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTMESH_MAX_BODY_BYTES", "not-a-number")
    result = CliRunner().invoke(cli, ["worker", "--burst"])
    assert result.exit_code == 1
    assert "invalid TRUSTMESH_* configuration" in result.output


def test_worker_refuses_an_old_schema(
    fake_queue: RedisJobQueue, db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    import trustmesh.store as store

    def outdated(url: str) -> Database:
        raise store.SchemaOutOfDateError(url, ["runs.kind"])

    monkeypatch.setattr(store, "Database", outdated)
    result = CliRunner().invoke(cli, ["worker", "--burst"])
    assert result.exit_code == 1
    assert "alembic upgrade head" in result.output


def test_worker_serves_metrics_and_stays_quiet_when_idle(
    fake_queue: RedisJobQueue, db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    import prometheus_client

    served: list[int] = []
    monkeypatch.setattr(
        prometheus_client, "start_http_server", lambda port, registry: served.append(port)
    )
    monkeypatch.setenv("TRUSTMESH_WORKER_ISOLATION", "thread")
    result = CliRunner().invoke(cli, ["worker", "--burst", "--metrics-port", "9464"])
    assert result.exit_code == 0, result.output
    assert served == [9464]
    assert "metrics on :9464/metrics" in result.output
    assert "processed:" not in result.output
