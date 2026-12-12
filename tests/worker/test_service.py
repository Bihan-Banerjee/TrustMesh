"""The queue worker: execution, retries, timeouts, recovery, and shutdown."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import update
from sqlalchemy.exc import OperationalError

from tests.worker.support import fast_config
from trustmesh.config import Settings
from trustmesh.obs.metrics import REGISTRY
from trustmesh.store import Database, claim_run, create_run, get_run
from trustmesh.store.db import RunJobRow, RunRow
from trustmesh.worker import runner as runner_module
from trustmesh.worker.queue import RedisJobQueue
from trustmesh.worker.service import Worker, WorkerConfig, retry_delay


def _submit(
    db: Database, queue: RedisJobQueue, run_id: str, kind: str = "analyze"
) -> None:
    create_run(db, run_id, "starter-org", kind=kind)
    queue.enqueue(run_id, "starter-org", kind)


def _run(db: Database, queue: RedisJobQueue, **config: Any) -> Worker:
    worker = Worker(db, queue, fast_config(**config))
    worker.run(burst=True, install_signal_handlers=False)
    return worker


def _status(db: Database, run_id: str) -> dict[str, Any]:
    run = get_run(db, run_id)
    assert run is not None
    return run


def _metric(name: str, labels: dict[str, str] | None = None) -> float:
    return REGISTRY.get_sample_value(name, labels or {}) or 0.0


def _flaky(failures: int) -> Callable[[str, object], dict[str, Any]]:
    """A compute_job that raises a transient error ``failures`` times first."""

    real = runner_module.compute_job
    calls = {"n": 0}

    def compute(kind: str, env: object) -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] <= failures:
            raise OperationalError("SELECT 1", {}, Exception("database is restarting"))
        return real(kind, env)

    return compute


@pytest.mark.parametrize("kind", ["analyze", "graph", "report"])
def test_jobs_complete(db: Database, queue: RedisJobQueue, kind: str) -> None:
    _submit(db, queue, "r1", kind)
    worker = _run(db, queue)

    run = _status(db, "r1")
    assert run["status"] == "completed", run["error"]
    assert run["findings"] and run["attempts"] == 1
    assert worker.summary.counts == {"completed": 1}
    stats = queue.stats()
    assert (stats.waiting, stats.in_flight, stats.delayed, stats.dead) == (0, 0, 0, 0)


def test_duplicate_deliveries_run_once(db: Database, queue: RedisJobQueue) -> None:
    _submit(db, queue, "r1")
    queue.enqueue("r1", "starter-org", "analyze")
    worker = _run(db, queue, concurrency=1)
    assert worker.summary.counts == {"completed": 1, "skipped": 1}
    assert _status(db, "r1")["attempts"] == 1


def test_permanent_failures_are_not_retried(db: Database, queue: RedisJobQueue) -> None:
    create_run(db, "missing", "starter-org")
    queue.enqueue("missing", "no-such-env", "analyze")
    _submit(db, queue, "bad-kind", kind="bogus")
    worker = _run(db, queue)

    missing = _status(db, "missing")
    assert missing["status"] == "failed" and missing["attempts"] == 1
    assert "environment not found" in missing["error"]
    assert "unknown job kind" in _status(db, "bad-kind")["error"]
    assert worker.summary.counts == {"failed": 2}


def test_transient_failures_are_retried(
    db: Database, queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner_module, "compute_job", _flaky(failures=1))
    retried_before = _metric(
        "trustmesh_jobs_total", {"kind": "analyze", "outcome": "retried"}
    )
    _submit(db, queue, "r1")
    worker = _run(db, queue)

    run = _status(db, "r1")
    assert run["status"] == "completed" and run["attempts"] == 2
    assert worker.summary.counts == {"retried": 1, "completed": 1}
    retried_after = _metric(
        "trustmesh_jobs_total", {"kind": "analyze", "outcome": "retried"}
    )
    assert retried_after == retried_before + 1


def test_exhausted_retries_are_dead_lettered(
    db: Database, queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner_module, "compute_job", _flaky(failures=99))
    _submit(db, queue, "r1")
    worker = _run(db, queue, max_attempts=2)

    run = _status(db, "r1")
    assert run["status"] == "failed" and run["attempts"] == 2
    assert run["error"].startswith("gave up after 2 attempts")
    assert worker.summary.counts == {"retried": 1, "dead_lettered": 1}
    [dead] = queue.dead_letters()
    assert dead["run_id"] == "r1" and dead["attempts"] == "2"


def test_thread_timeout_fails_the_run_and_fences_the_late_result(
    db: Database, queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = runner_module.compute_job
    finished = threading.Event()

    def slow(kind: str, env: object) -> dict[str, Any]:
        time.sleep(0.6)
        result = real(kind, env)
        finished.set()
        return result

    monkeypatch.setattr(runner_module, "compute_job", slow)
    _submit(db, queue, "r1")
    worker = _run(db, queue, job_timeout=0.1)

    assert worker.summary.counts == {"timed_out": 1}
    assert finished.wait(10)
    time.sleep(0.2)  # let the late finish attempt run
    run = _status(db, "r1")
    assert run["status"] == "failed" and "timed out after 0.1s" in run["error"]
    assert run["findings"] is None


def test_jobs_of_a_dead_worker_are_taken_over(db: Database, queue: RedisJobQueue) -> None:
    _submit(db, queue, "r1")
    queue.read("dead-worker", count=1, block_ms=0)
    assert claim_run(db, "r1", "dead-worker") == 1  # it started, then died
    time.sleep(0.05)

    worker = _run(db, queue, visibility_timeout=0.01)
    run = _status(db, "r1")
    assert run["status"] == "completed" and run["attempts"] == 2
    assert worker.summary.counts == {"completed": 1}


def test_a_job_that_keeps_killing_workers_is_dead_lettered(
    db: Database, queue: RedisJobQueue
) -> None:
    _submit(db, queue, "r1")
    queue.read("dead-worker", count=1, block_ms=0)
    claim_run(db, "r1", "dead-worker")
    time.sleep(0.05)

    worker = _run(db, queue, visibility_timeout=0.01, max_attempts=1)
    run = _status(db, "r1")
    assert run["status"] == "failed" and "gave up after 1 attempts" in run["error"]
    assert worker.summary.counts == {"dead_lettered": 1}
    assert queue.stats().dead == 1


def test_worker_reaps_abandoned_runs(db: Database, queue: RedisJobQueue) -> None:
    create_run(db, "lost", "starter-org")
    past = datetime.now(UTC) - timedelta(hours=7)
    with db.session() as session:
        session.execute(update(RunRow).where(RunRow.id == "lost").values(created_at=past))
        session.execute(
            update(RunJobRow).where(RunJobRow.run_id == "lost").values(updated_at=past)
        )
        session.commit()
    before = _metric("trustmesh_runs_reaped_total")
    _run(db, queue, reap_interval=0.0)
    assert _status(db, "lost")["status"] == "failed"
    assert _metric("trustmesh_runs_reaped_total") == before + 1


def test_graceful_stop_waits_for_running_jobs(
    db: Database, queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = runner_module.compute_job
    started = threading.Event()

    def slow(kind: str, env: object) -> dict[str, Any]:
        started.set()
        time.sleep(0.4)
        return real(kind, env)

    monkeypatch.setattr(runner_module, "compute_job", slow)
    _submit(db, queue, "r1")
    worker = Worker(db, queue, fast_config())
    thread = threading.Thread(
        target=worker.run, kwargs={"install_signal_handlers": False}
    )
    thread.start()
    assert started.wait(10)
    worker.stop()
    thread.join(10)

    assert not thread.is_alive()
    assert _status(db, "r1")["status"] == "completed"
    assert queue.stats().in_flight == 0
    assert queue.live_workers() == []


def test_jobs_left_at_shutdown_are_taken_over(db: Database, queue: RedisJobQueue) -> None:
    # Process isolation: stopping with no grace kills the job's child process
    # (still starting its interpreter), and leaves the queue entry unacknowledged.
    _submit(db, queue, "r1")
    first = Worker(db, queue, fast_config(isolation="process", shutdown_grace=0.0))
    thread = threading.Thread(target=first.run, kwargs={"install_signal_handlers": False})
    thread.start()
    deadline = time.time() + 10
    while _status(db, "r1")["status"] != "running" and time.time() < deadline:
        time.sleep(0.01)
    first.stop()
    thread.join(20)

    assert not thread.is_alive()
    assert queue.stats().in_flight == 1
    assert _status(db, "r1")["status"] == "running"

    second = _run(db, queue, name="w2", visibility_timeout=0.01)
    run = _status(db, "r1")
    assert run["status"] == "completed" and run["attempts"] == 2
    assert second.summary.counts == {"completed": 1}


def test_queue_errors_do_not_stop_the_worker(
    db: Database, queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_promote = queue.promote_due
    calls = {"n": 0}

    def flaky_promote(now: float | None = None, limit: int = 100) -> int:
        calls["n"] += 1
        if calls["n"] == 1:
            raise ConnectionError("redis went away")
        return real_promote(now, limit)

    monkeypatch.setattr(queue, "promote_due", flaky_promote)
    before = _metric("trustmesh_queue_errors_total")
    _submit(db, queue, "r1")
    _run(db, queue)
    assert _status(db, "r1")["status"] == "completed"
    assert _metric("trustmesh_queue_errors_total") == before + 1


def test_process_isolation_runs_jobs_in_a_child_process(
    db: Database, queue: RedisJobQueue
) -> None:
    _submit(db, queue, "r1")
    worker = _run(db, queue, isolation="process", job_timeout=120.0)
    run = _status(db, "r1")
    assert run["status"] == "completed", run["error"]
    assert worker.summary.counts == {"completed": 1}


def test_process_isolation_kills_jobs_at_the_timeout(
    db: Database, queue: RedisJobQueue
) -> None:
    # Starting a fresh interpreter alone takes longer than 50 ms.
    _submit(db, queue, "r1")
    worker = _run(db, queue, isolation="process", job_timeout=0.05)
    run = _status(db, "r1")
    assert run["status"] == "failed" and "timed out" in run["error"]
    assert worker.summary.counts == {"timed_out": 1}


def test_retry_delay_grows_and_is_capped() -> None:
    assert 8 <= retry_delay(1, 10) <= 12
    assert 16 <= retry_delay(2, 10) <= 24
    assert retry_delay(30, 10) <= 600 * 1.2


def test_config_from_settings_applies_only_given_overrides() -> None:
    settings = Settings(worker_concurrency=5, job_timeout=60, worker_isolation="thread")
    config = WorkerConfig.from_settings(settings, concurrency=None, name="named")
    assert (config.concurrency, config.job_timeout, config.isolation) == (
        5,
        60.0,
        "thread",
    )
    assert config.name == "named"


def test_job_children_exit_when_their_worker_is_killed(tmp_path: Path) -> None:
    import multiprocessing

    from tests.worker.support import parent_with_child

    heartbeat = tmp_path / "beat"
    parent = multiprocessing.get_context("spawn").Process(
        target=parent_with_child, args=(str(heartbeat),)
    )
    parent.start()
    deadline = time.time() + 60
    while not heartbeat.exists() and time.time() < deadline:
        time.sleep(0.05)
    assert heartbeat.exists(), "the child never started"

    parent.kill()  # like SIGKILL or an OOM kill of the worker
    parent.join(10)
    time.sleep(1.0)
    last = heartbeat.stat().st_mtime
    time.sleep(1.0)
    assert heartbeat.stat().st_mtime == last, "the orphaned child kept running"
