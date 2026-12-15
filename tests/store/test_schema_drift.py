"""A database from an older schema must fail fast with a fix, not 500 per request.

Regression test: a SQLite file created before tenant scoping existed has an
``environments`` table without a ``tenant`` column. ``create_all`` leaves it alone,
so every request used to fail with ``no such column: environments.tenant``.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from trustmesh.cli.main import app as cli
from trustmesh.store import Database, SchemaOutOfDateError


def _legacy_db(path: Path) -> str:
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE environments (id VARCHAR PRIMARY KEY, name VARCHAR, "
        "captured_at VARCHAR, document TEXT, created_at DATETIME)"
    )
    connection.commit()
    connection.close()
    return f"sqlite:///{path}"


def test_fresh_database_has_no_schema_problems(tmp_path: Path) -> None:
    db = Database(url=f"sqlite:///{tmp_path / 'fresh.db'}")
    assert db.schema_problems() == []


def test_legacy_database_is_rejected_with_instructions(tmp_path: Path) -> None:
    url = _legacy_db(tmp_path / "legacy.db")
    with pytest.raises(SchemaOutOfDateError) as info:
        Database(url=url)
    assert "environments.tenant" in info.value.problems
    assert "alembic upgrade head" in str(info.value)


def test_error_message_never_leaks_a_password() -> None:
    error = SchemaOutOfDateError("postgresql://user:hunter2@db/trustmesh", ["x.y"])
    assert "hunter2" not in str(error)


def test_serve_exits_cleanly_on_outdated_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTMESH_DATABASE_URL", _legacy_db(tmp_path / "legacy.db"))
    result = CliRunner().invoke(cli, ["serve"])
    assert result.exit_code == 1
    # Rich wraps the message around the (long, on Windows) database path.
    assert "outdated schema" in " ".join(result.output.split())
