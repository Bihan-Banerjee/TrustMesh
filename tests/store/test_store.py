"""Tests for the persistence repository."""

from __future__ import annotations

from pathlib import Path

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import (
    Database,
    create_run,
    get_run,
    load_environment,
    save_environment,
    set_run_status,
)


def _db(tmp_path: Path) -> Database:
    return Database(url=f"sqlite:///{tmp_path / 'test.db'}")


def test_environment_roundtrip(tmp_path: Path) -> None:
    db = _db(tmp_path)
    env = build_starter_org()
    save_environment(db, env)
    restored = load_environment(db, env.environment_id)
    assert restored == env


def test_missing_environment_is_none(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert load_environment(db, "nope") is None


def test_run_lifecycle(tmp_path: Path) -> None:
    db = _db(tmp_path)
    env = build_starter_org()
    save_environment(db, env)
    create_run(db, "run1", env.environment_id)

    run = get_run(db, "run1")
    assert run is not None
    assert run["status"] == "queued"

    set_run_status(db, "run1", "completed", findings={"findings": []})
    done = get_run(db, "run1")
    assert done is not None
    assert done["status"] == "completed"
    assert done["findings"] == {"findings": []}
    assert done["finished_at"] is not None
