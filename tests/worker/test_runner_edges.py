"""The job runners' less common outcomes (SQLite and fakeredis only)."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy.exc import OperationalError

from trustmesh.store import Database, create_run, get_run
from trustmesh.worker import runner as runner_module
from trustmesh.worker.queue import RedisJobQueue
from trustmesh.worker.runner import (
    InProcessJobRunner,
    JobOutcome,
    RedisJobRunner,
    run_analysis,
    run_job,
)


def _status(db: Database, run_id: str) -> dict[str, Any]:
    run = get_run(db, run_id)
    assert run is not None
    return run


def test_a_run_that_is_not_queued_is_skipped(db: Database) -> None:
    create_run(db, "r1", "starter-org")
    assert run_job(db, "r1", "starter-org").outcome is JobOutcome.COMPLETED
    again = run_job(db, "r1", "starter-org")
    assert (again.outcome, again.error) == (JobOutcome.SKIPPED, "not queued")


def test_in_process_transient_errors_fail_the_run(
    db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    def flaky(kind: str, env: object) -> dict[str, Any]:
        raise OperationalError("SELECT 1", {}, Exception("database is restarting"))

    monkeypatch.setattr(runner_module, "compute_job", flaky)
    create_run(db, "r2", "starter-org")
    result = run_job(db, "r2", "starter-org")
    assert result.outcome is JobOutcome.FAILED
    assert "OperationalError" in (result.error or "")
    assert _status(db, "r2")["status"] == "failed"


def test_the_compatibility_entry_point_runs_an_analysis(db: Database) -> None:
    create_run(db, "r3", "starter-org")
    run_analysis(db, "r3", "starter-org")
    assert _status(db, "r3")["status"] == "completed"


def test_a_crashing_pool_job_is_logged_not_lost(
    db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("database vanished")

    monkeypatch.setattr(runner_module, "run_job", explode)
    runner_module._run_job_logged(db, "r4", "starter-org", "analyze")  # does not raise


def test_waiting_for_a_run_that_never_finishes(db: Database) -> None:
    create_run(db, "r5", "starter-org")
    runner = InProcessJobRunner(db, max_workers=1)
    try:
        assert runner.problems() == []
        assert runner.queue_stats() is None
        run = runner.wait("r5", timeout=0.05)
        assert run is not None and run["status"] == "queued"
        runner.submit_analysis("r5", "starter-org")
        finished = runner.wait("r5", timeout=30)
        assert finished is not None and finished["status"] == "completed"
    finally:
        runner.shutdown()


def test_the_redis_runner_reports_an_unreachable_queue(queue: RedisJobQueue) -> None:
    runner = RedisJobRunner(queue)
    runner.submit_analysis("r6", "starter-org")
    assert runner.problems() == []
    stats = runner.queue_stats()
    assert stats is not None

    class Down:
        def ping(self) -> None:
            raise ConnectionError("refused")

    assert RedisJobRunner(Down()).problems() == ["job queue unreachable: ConnectionError"]  # type: ignore[arg-type]
    runner.shutdown()


# -- the Redis queue ----------------------------------------------------------------


def test_group_creation_reraises_unexpected_errors(queue: RedisJobQueue) -> None:
    import redis as redis_lib

    def broken(*args: Any, **kwargs: Any) -> None:
        raise redis_lib.ResponseError("WRONGTYPE Operation against a key")

    queue.client.xgroup_create = broken  # type: ignore[method-assign]
    with pytest.raises(redis_lib.ResponseError, match="WRONGTYPE"):
        queue.ensure_group()


def test_reclaimed_malformed_entries_are_acknowledged(queue: RedisJobQueue) -> None:
    import time

    from trustmesh.worker.queue import GROUP

    queue.ensure_group()
    queue.client.xadd(queue.stream, {"run_id": "r1"})
    queue.client.xreadgroup(GROUP, "dead-worker", {queue.stream: ">"}, count=1)
    time.sleep(0.02)
    assert queue.reclaim("w2", min_idle_ms=10, count=5) == []
    assert queue.stats().in_flight == 0


class _Pipe:
    """A pipeline whose WATCH sees another worker win the race."""

    def __init__(self, real: Any, *, gone: bool = False, conflict: bool = False) -> None:
        self.real, self.gone, self.conflict = real, gone, conflict

    def __enter__(self) -> _Pipe:
        return self

    def __exit__(self, *exc: object) -> None:
        self.real.reset()

    def zscore(self, key: str, member: str) -> Any:
        return None if self.gone else self.real.zscore(key, member)

    def execute(self) -> Any:
        import redis as redis_lib

        if self.conflict:
            raise redis_lib.WatchError("the delayed set changed")
        return self.real.execute()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.real, name)


@pytest.mark.parametrize("race", ["gone", "conflict"])
def test_promotion_yields_to_another_worker(
    queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch, race: str
) -> None:
    from trustmesh.worker.queue import JobMessage

    queue.schedule(JobMessage("r1", "env-a", "analyze"), delay_seconds=0)
    real_pipeline = queue.client.pipeline
    monkeypatch.setattr(
        queue.client, "pipeline", lambda: _Pipe(real_pipeline(), **{race: True})
    )
    assert queue.promote_due(now=10**10) == 0


def test_blank_worker_records_are_skipped(queue: RedisJobQueue) -> None:
    queue.register_worker("w1", {"name": "w1"}, ttl_seconds=60)
    queue.client.set(f"{queue.prefix}:workers:w2", "")
    assert queue.live_workers() == [{"name": "w1"}]


def test_a_failed_graph_job_is_recorded_without_analysis_metrics(
    db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(kind: str, env: object) -> dict[str, Any]:
        raise ValueError("graph too large")

    monkeypatch.setattr(runner_module, "compute_job", broken)
    create_run(db, "r-graph", "starter-org", kind="graph")
    result = run_job(db, "r-graph", "starter-org", "graph")
    assert (result.outcome, result.error) == (JobOutcome.FAILED, "graph too large")
    assert _status(db, "r-graph")["status"] == "failed"
