"""Run lifecycle: claims, fencing, release, reaping, and requeue."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import update

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import (
    Database,
    claim_run,
    create_run,
    finish_run,
    get_run,
    reap_stale_runs,
    release_run,
    requeue_run,
    save_environment,
)
from trustmesh.store.db import RunJobRow, RunRow


@pytest.fixture
def db(tmp_path: Path) -> Database:
    database = Database(url=f"sqlite:///{tmp_path / 'runs.db'}")
    save_environment(database, build_starter_org())
    return database


def test_create_run_records_kind_and_zero_attempts(db: Database) -> None:
    create_run(db, "r1", "starter-org", kind="report")
    run = get_run(db, "r1")
    assert run is not None
    assert (run["status"], run["kind"], run["attempts"]) == ("queued", "report", 0)


def test_claim_is_exclusive_unless_taking_over(db: Database) -> None:
    create_run(db, "r1", "starter-org")
    assert claim_run(db, "r1", "w1") == 1
    assert claim_run(db, "r1", "w2") is None  # a live owner keeps it
    assert claim_run(db, "r1", "w2", takeover=True) == 2
    assert claim_run(db, "missing", "w1", takeover=True) is None


def test_only_the_current_attempt_can_finish(db: Database) -> None:
    create_run(db, "r1", "starter-org")
    first = claim_run(db, "r1", "w1")
    second = claim_run(db, "r1", "w2", takeover=True)
    assert first == 1 and second == 2

    assert not finish_run(db, "r1", 1, "completed", findings={"from": "stale"})
    assert finish_run(db, "r1", 2, "completed", findings={"from": "current"})
    run = get_run(db, "r1")
    assert run is not None
    assert run["status"] == "completed" and run["findings"] == {"from": "current"}
    assert run["finished_at"] is not None

    # A finished run cannot be claimed again, even by a takeover.
    assert claim_run(db, "r1", "w3", takeover=True) is None
    assert not finish_run(db, "r1", 2, "failed", error="late")
    with pytest.raises(ValueError, match="terminal"):
        finish_run(db, "r1", 2, "running")


def test_release_puts_the_run_back_for_a_retry(db: Database) -> None:
    create_run(db, "r1", "starter-org")
    attempt = claim_run(db, "r1", "w1")
    assert attempt == 1
    assert not release_run(db, "r1", 7, "wrong attempt")
    assert release_run(db, "r1", 1, "attempt 1 failed, retrying")
    run = get_run(db, "r1")
    assert run is not None and run["status"] == "queued"
    assert run["error"] == "attempt 1 failed, retrying"
    assert claim_run(db, "r1", "w2") == 2


def test_runs_created_before_1_2_get_a_job_row_on_claim(db: Database) -> None:
    with db.session() as session:
        session.add(RunRow(id="legacy", environment_id="starter-org", status="queued"))
        session.commit()
    before = get_run(db, "legacy")
    assert before is not None and before["kind"] is None and before["attempts"] == 0
    assert claim_run(db, "legacy", "w1", kind="graph") == 1
    after = get_run(db, "legacy")
    assert after is not None and after["kind"] == "graph"


def _age(db: Database, run_id: str, seconds: float) -> None:
    past = datetime.now(UTC) - timedelta(seconds=seconds)
    with db.session() as session:
        session.execute(update(RunRow).where(RunRow.id == run_id).values(created_at=past))
        session.execute(
            update(RunJobRow).where(RunJobRow.run_id == run_id).values(updated_at=past)
        )
        session.commit()


def test_reaper_fails_only_runs_without_recent_progress(db: Database) -> None:
    create_run(db, "stale-queued", "starter-org")
    create_run(db, "stale-running", "starter-org")
    claim_run(db, "stale-running", "w1")
    create_run(db, "fresh", "starter-org")
    create_run(db, "done", "starter-org")
    claim_run(db, "done", "w1")
    finish_run(db, "done", 1, "completed", findings={})
    for run_id in ("stale-queued", "stale-running", "done"):
        _age(db, run_id, 7200)

    assert sorted(reap_stale_runs(db, 3600)) == ["stale-queued", "stale-running"]
    reaped = get_run(db, "stale-running")
    assert reaped is not None and reaped["status"] == "failed"
    assert "abandoned" in (reaped["error"] or "")
    fresh, done = get_run(db, "fresh"), get_run(db, "done")
    assert fresh is not None and fresh["status"] == "queued"
    assert done is not None and done["status"] == "completed"
    assert reap_stale_runs(db, 3600) == []


def test_requeue_resets_a_failed_run(db: Database) -> None:
    create_run(db, "r1", "starter-org")
    claim_run(db, "r1", "w1")
    finish_run(db, "r1", 1, "failed", error="boom")
    assert requeue_run(db, "r1")
    run = get_run(db, "r1")
    assert run is not None
    assert (run["status"], run["attempts"], run["error"]) == ("queued", 0, None)
    assert not requeue_run(db, "r1")  # only failed runs
    assert claim_run(db, "r1", "w1") == 1


def test_a_run_finished_while_reaping_is_left_alone(
    db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    from trustmesh.store import runs

    create_run(db, "racing", "starter-org")
    _age(db, "racing", 7200)
    # Another process moved the run on between the scan and the update.
    monkeypatch.setattr(runs, "_rowcount", lambda result: 0)
    assert reap_stale_runs(db, 3600) == []
