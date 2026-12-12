"""The API with the Redis job queue: submit, readiness, metrics, failure modes."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import fakeredis
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import update

from trustmesh.api import create_app
from trustmesh.config import Settings
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import Database, create_run, get_run
from trustmesh.store.db import RunJobRow, RunRow
from trustmesh.worker import InProcessJobRunner, RedisJobRunner, build_runner
from trustmesh.worker.queue import QueueStats, RedisJobQueue
from trustmesh.worker.service import Worker, WorkerConfig


@pytest.fixture
def db(tmp_path: Path) -> Database:
    return Database(url=f"sqlite:///{tmp_path / 'api-queue.db'}")


@pytest.fixture
def queue() -> RedisJobQueue:
    client = fakeredis.FakeRedis(server=fakeredis.FakeServer(), decode_responses=True)
    return RedisJobQueue(client, prefix="apitest")


def _drain(db: Database, queue: RedisJobQueue) -> None:
    config = WorkerConfig(name="w", isolation="thread", block_ms=10, stats_interval=0)
    Worker(db, queue, config).run(burst=True, install_signal_handlers=False)


def test_jobs_go_through_the_queue_to_a_worker(
    db: Database, queue: RedisJobQueue
) -> None:
    client = TestClient(create_app(db=db, runner=RedisJobRunner(queue)))
    env = build_starter_org()
    assert (
        client.post("/environments", json=env.model_dump(mode="json")).status_code == 200
    )

    analyze = client.post(f"/environments/{env.environment_id}/analyze")
    report = client.post(
        f"/environments/{env.environment_id}/jobs", json={"kind": "report"}
    )
    assert analyze.status_code == report.status_code == 202
    assert queue.stats().waiting == 2
    queued = client.get(f"/runs/{analyze.json()['run_id']}").json()
    assert (queued["status"], queued["kind"], queued["attempts"]) == (
        "queued",
        "analyze",
        0,
    )

    _drain(db, queue)

    done = client.get(f"/runs/{analyze.json()['run_id']}").json()
    assert done["status"] == "completed" and done["attempts"] == 1
    assert done["findings"]["findings"]
    report_run = client.get(f"/runs/{report.json()['run_id']}").json()
    assert report_run["status"] == "completed" and report_run["kind"] == "report"


class _BrokenRunner(InProcessJobRunner):
    def submit_job(self, run_id: str, environment_id: str, kind: str) -> None:
        raise ConnectionError("redis is down")

    def problems(self) -> list[str]:
        return ["job queue unreachable: ConnectionError"]

    def queue_stats(self) -> QueueStats | None:
        raise ConnectionError("redis is down")


def test_an_unreachable_queue_fails_the_run_and_returns_503(db: Database) -> None:
    client = TestClient(create_app(db=db, runner=_BrokenRunner(db)))
    env = build_starter_org()
    client.post("/environments", json=env.model_dump(mode="json"))

    response = client.post(f"/environments/{env.environment_id}/analyze")
    assert response.status_code == 503
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.headers["retry-after"] == "30"

    with db.session() as session:
        [run_id] = [row.id for row in session.query(RunRow).all()]
    run = get_run(db, run_id)
    assert run is not None and run["status"] == "failed"
    assert "could not queue the job" in run["error"]

    ready = client.get("/readyz")
    assert ready.status_code == 503 and "job queue unreachable" in ready.json()["detail"]
    assert client.get("/metrics").status_code == 200  # scraping still works


def test_readiness_and_metrics_report_the_queue(
    db: Database, queue: RedisJobQueue
) -> None:
    client = TestClient(create_app(db=db, runner=RedisJobRunner(queue)))
    assert client.get("/readyz").json()["status"] == "ready"
    queue.enqueue("r1", "env", "analyze")
    body = client.get("/metrics").text
    assert 'trustmesh_job_queue{state="waiting"} 1.0' in body


def test_startup_fails_runs_abandoned_by_a_crashed_process(db: Database) -> None:
    from trustmesh.store import save_environment

    save_environment(db, build_starter_org())
    create_run(db, "orphan", "starter-org")
    past = datetime.now(UTC) - timedelta(days=2)
    with db.session() as session:
        session.execute(
            update(RunRow).where(RunRow.id == "orphan").values(created_at=past)
        )
        session.execute(
            update(RunJobRow).where(RunJobRow.run_id == "orphan").values(updated_at=past)
        )
        session.commit()

    with TestClient(create_app(db=db, synchronous=True)):
        pass  # the lifespan startup reaps
    run = get_run(db, "orphan")
    assert run is not None and run["status"] == "failed" and "abandoned" in run["error"]


def test_build_runner_follows_settings(db: Database) -> None:
    redis = Settings(queue_backend="redis", redis_url="redis://127.0.0.1:1/0")
    assert isinstance(build_runner(redis, db), RedisJobRunner)
    assert isinstance(build_runner(redis, db, synchronous=True), InProcessJobRunner)
    assert isinstance(build_runner(Settings(), db), InProcessJobRunner)


def test_queue_settings_are_validated() -> None:
    with pytest.raises(ValidationError, match="TRUSTMESH_REDIS_URL"):
        Settings(queue_backend="redis")
    with pytest.raises(ValidationError, match="RUN_STALE_AFTER"):
        Settings(job_timeout=3600, run_stale_after=3600)
    with pytest.raises(ValidationError):
        Settings(worker_isolation="fork")  # type: ignore[arg-type]
