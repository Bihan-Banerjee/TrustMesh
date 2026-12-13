"""The job queue against a real Redis server.

fakeredis covers the logic; this checks the exact command semantics (stream
consumer groups, XAUTOCLAIM, WATCH/MULTI) on a real server. Runs only when
``TRUSTMESH_TEST_REDIS_URL`` is set, as in the CI ``queue-integration`` job.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.exc import OperationalError

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import Database, claim_run, create_run, get_run, save_environment
from trustmesh.worker import runner as runner_module
from trustmesh.worker.queue import RedisJobQueue
from trustmesh.worker.service import Worker, WorkerConfig

REDIS_URL = os.environ.get("TRUSTMESH_TEST_REDIS_URL")
pytestmark = pytest.mark.skipif(not REDIS_URL, reason="TRUSTMESH_TEST_REDIS_URL not set")


@pytest.fixture
def queue() -> Iterator[RedisJobQueue]:
    assert REDIS_URL is not None
    prefix = f"tmtest-{uuid.uuid4().hex[:10]}"
    q = RedisJobQueue.from_url(REDIS_URL, prefix)
    yield q
    for key in q.client.scan_iter(match=f"{prefix}:*"):
        q.client.delete(key)
    q.close()


@pytest.fixture
def db(tmp_path: Path) -> Database:
    database = Database(url=f"sqlite:///{tmp_path / 'real-redis.db'}")
    save_environment(database, build_starter_org())
    return database


def _config(**overrides: Any) -> WorkerConfig:
    values: dict[str, Any] = {
        "name": "it-worker",
        "isolation": "thread",
        "block_ms": 50,
        "retry_backoff": 0.05,
        "stats_interval": 0.0,
    }
    values.update(overrides)
    return WorkerConfig(**values)


def test_all_job_kinds_complete_in_child_processes(
    db: Database, queue: RedisJobQueue
) -> None:
    for kind in ("analyze", "graph", "report"):
        create_run(db, kind, "starter-org", kind=kind)
        queue.enqueue(kind, "starter-org", kind)
    summary = Worker(db, queue, _config(isolation="process", concurrency=3)).run(
        burst=True, install_signal_handlers=False
    )
    assert summary.counts == {"completed": 3}
    for kind in ("analyze", "graph", "report"):
        run = get_run(db, kind)
        assert run is not None and run["status"] == "completed", run


def test_reclaim_and_retry_on_a_real_server(
    db: Database, queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A dead worker's job is taken over, then fails transiently once and is retried
    # through the delayed set (WATCH/MULTI promotion).
    real = runner_module.compute_job
    calls = {"n": 0}

    def flaky(kind: str, env: object) -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise OperationalError("SELECT 1", {}, Exception("db restarting"))
        return real(kind, env)

    monkeypatch.setattr(runner_module, "compute_job", flaky)
    create_run(db, "r1", "starter-org")
    queue.enqueue("r1", "starter-org", "analyze")
    queue.read("dead-worker", count=1, block_ms=0)
    claim_run(db, "r1", "dead-worker")
    # Idle past the visibility timeout, which stays long enough that this worker's
    # own in-flight attempt is never reclaimed on a slow or busy machine.
    time.sleep(1.2)

    summary = Worker(db, queue, _config(visibility_timeout=1.0)).run(
        burst=True, install_signal_handlers=False
    )
    run = get_run(db, "r1")
    assert run is not None and run["status"] == "completed"
    assert run["attempts"] == 3  # dead worker, transient failure, success
    assert summary.counts == {"retried": 1, "completed": 1}
    stats = queue.stats()
    assert (stats.waiting, stats.in_flight, stats.delayed, stats.dead) == (0, 0, 0, 0)
