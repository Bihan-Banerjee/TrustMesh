"""Tests for the in-process analysis job runner."""

from __future__ import annotations

from pathlib import Path

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import Database, create_run, get_run, save_environment
from trustmesh.worker import InProcessJobRunner


def test_async_job_completes(tmp_path: Path) -> None:
    db = Database(url=f"sqlite:///{tmp_path / 'worker.db'}")
    save_environment(db, build_starter_org())
    runner = InProcessJobRunner(db)
    create_run(db, "r1", "starter-org")

    runner.submit_analysis("r1", "starter-org")
    run = runner.wait("r1", timeout=30)

    assert run is not None
    assert run["status"] == "completed"
    assert run["findings"]["findings"]
    runner.shutdown()


def test_job_failure_is_recorded(tmp_path: Path) -> None:
    db = Database(url=f"sqlite:///{tmp_path / 'worker2.db'}")
    runner = InProcessJobRunner(db, synchronous=True)
    create_run(db, "r2", "missing-env")

    runner.submit_analysis("r2", "missing-env")
    run = get_run(db, "r2")

    assert run is not None
    assert run["status"] == "failed"
    assert run["error"]
