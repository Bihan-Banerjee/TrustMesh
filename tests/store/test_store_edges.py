"""Edge cases of the store: redaction, schema drift, run updates and snapshots."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import sqlalchemy as sa

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.ir.models import _as_str_list
from trustmesh.store import repo
from trustmesh.store.db import Database, _redact
from trustmesh.store.migrate import ADVISORY_LOCK_KEY, _serialize_upgrades


def _db(tmp_path: Path) -> Database:
    return Database(f"sqlite:///{tmp_path / 'tm.db'}")


def test_unparseable_urls_are_hidden_entirely() -> None:
    assert _redact("::not a url::") == "<database>"


def test_a_dropped_table_is_reported(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with db.engine.begin() as connection:
        connection.execute(sa.text("DROP TABLE audit_events"))
    assert "audit_events" in db.schema_problems()


def test_updates_to_missing_runs_are_ignored(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo.set_run_status(db, "no-such-run", "failed", error="boom")
    assert repo.get_run(db, "no-such-run") is None


def test_errors_are_recorded_on_runs(tmp_path: Path) -> None:
    db = _db(tmp_path)
    env = build_starter_org()
    repo.save_environment(db, env)
    repo.create_run(db, "r1", env.environment_id)
    repo.set_run_status(db, "r1", "failed", error="boom")
    run = repo.get_run(db, "r1")
    assert run is not None
    assert run["error"] == "boom" and run["finished_at"] is not None


def test_saving_a_snapshot_twice_replaces_it(tmp_path: Path) -> None:
    db = _db(tmp_path)
    env = build_starter_org()
    first = repo.save_snapshot(db, env)
    renamed = env.model_copy(update={"name": "renamed"})
    assert repo.save_snapshot(db, renamed) == first


def test_only_postgres_takes_the_upgrade_lock() -> None:
    calls: list[Any] = []

    def connection(name: str) -> SimpleNamespace:
        return SimpleNamespace(
            dialect=SimpleNamespace(name=name),
            execute=lambda *args: calls.append(args),
        )

    _serialize_upgrades(connection("sqlite"))
    assert calls == []
    _serialize_upgrades(connection("postgresql"))
    ((statement, params),) = calls
    assert "pg_advisory_xact_lock" in str(statement)
    assert params == {"key": ADVISORY_LOCK_KEY}


def test_scalar_or_list_fields_become_string_lists() -> None:
    assert _as_str_list(None) == []
    assert _as_str_list("s3:GetObject") == ["s3:GetObject"]
    assert _as_str_list(("a", 1)) == ["a", "1"]
    assert _as_str_list(7) == ["7"]


def test_unscoped_listing_and_intermediate_statuses(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo.save_environment(db, build_starter_org(), tenant="acme")
    assert [env["id"] for env in repo.list_environments(db)] == ["starter-org"]
    repo.create_run(db, "r-mid", "starter-org")
    repo.set_run_status(db, "r-mid", "running")
    run = repo.get_run(db, "r-mid")
    assert run is not None
    assert run["status"] == "running" and run["finished_at"] is None


def test_other_databases_skip_the_sqlite_tuning(tmp_path: Path, monkeypatch: Any) -> None:
    from trustmesh.store import db as db_module

    real = sa.create_engine(f"sqlite:///{tmp_path / 'pg.db'}")
    seen: list[Any] = []

    def fake_engine(url: str, **kwargs: Any) -> Any:
        seen.append(kwargs["connect_args"])
        return real

    monkeypatch.setattr(db_module, "create_engine", fake_engine)
    monkeypatch.setattr(
        db_module,
        "_enable_sqlite_concurrency",
        lambda engine: (_ for _ in ()).throw(AssertionError("sqlite only")),
    )
    database = Database(url="postgresql://tm@db.invalid/tm")
    assert seen == [{}]
    assert database.schema_problems() == []
