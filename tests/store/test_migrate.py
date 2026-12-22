"""``trustmesh db``: packaged migrations, adoption, and idempotent upgrades."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("alembic")

from typer.testing import CliRunner

from trustmesh.cli.main import app
from trustmesh.store import Database
from trustmesh.store.migrate import (
    BASELINE,
    head_revision,
    migration_status,
    upgrade_database,
)

runner = CliRunner()


def _url(tmp_path: Path, name: str = "db.sqlite") -> str:
    return f"sqlite:///{(tmp_path / name).as_posix()}"


def test_head_is_the_newest_packaged_migration() -> None:
    assert head_revision() == "0004_schedules"


def test_upgrade_builds_an_empty_database(tmp_path: Path) -> None:
    url = _url(tmp_path)
    result = upgrade_database(url)
    assert (result.before, result.after, result.adopted) == (None, head_revision(), False)
    assert result.changed
    assert Database(url=url).schema_problems() == []
    assert migration_status(url).up_to_date


def test_upgrade_is_idempotent(tmp_path: Path) -> None:
    url = _url(tmp_path)
    upgrade_database(url)
    again = upgrade_database(url)
    assert not again.changed and not again.adopted


def test_upgrade_adopts_a_database_the_service_created(tmp_path: Path) -> None:
    """1.x installs ran without migrations: the service created every table itself."""

    url = _url(tmp_path)
    Database(url=url)  # create_all, no alembic_version
    status = migration_status(url)
    assert status.current is None and status.unversioned_tables

    result = upgrade_database(url)
    assert result.adopted and result.after == head_revision()
    assert migration_status(url).up_to_date


def test_upgrade_keeps_data_in_an_adopted_database(tmp_path: Path) -> None:
    from trustmesh.store import create_run, get_run

    url = _url(tmp_path)
    db = Database(url=url)
    create_run(db, "r1", "env-1")
    db.engine.dispose()
    upgrade_database(url)
    assert get_run(Database(url=url), "r1") is not None


def test_upgrade_to_an_older_revision_then_head(tmp_path: Path) -> None:
    url = _url(tmp_path)
    assert upgrade_database(url, BASELINE).after == BASELINE
    status = migration_status(url)
    assert not status.up_to_date and not status.unversioned_tables
    assert upgrade_database(url).after == head_revision()


def test_upgrade_reads_the_url_from_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = _url(tmp_path, "from-settings.sqlite")
    monkeypatch.setenv("TRUSTMESH_DATABASE_URL", url)
    upgrade_database()
    assert migration_status().up_to_date


def test_cli_upgrade_and_status(tmp_path: Path) -> None:
    url = _url(tmp_path)

    behind = runner.invoke(app, ["db", "status", "--url", url, "--check"])
    assert behind.exit_code == 1
    assert "behind" in behind.output

    first = runner.invoke(app, ["db", "upgrade", "--url", url])
    assert first.exit_code == 0, first.output
    assert f"migrated empty -> {head_revision()}" in first.output

    second = runner.invoke(app, ["db", "upgrade", "--url", url])
    assert "already at" in second.output
    assert "setup plugin" not in first.output + second.output

    verbose = runner.invoke(app, ["db", "upgrade", "--url", url, "--verbose"])
    assert verbose.exit_code == 0

    ok = runner.invoke(app, ["db", "status", "--url", url, "--check", "--json"])
    assert ok.exit_code == 0
    payload = json.loads(ok.output)
    assert payload["up_to_date"] and payload["current"] == head_revision()


def test_cli_reports_adoption(tmp_path: Path) -> None:
    url = _url(tmp_path)
    Database(url=url).engine.dispose()
    status = runner.invoke(app, ["db", "status", "--url", url])
    assert "adopts it" in status.output
    result = runner.invoke(app, ["db", "upgrade", "--url", url])
    assert result.exit_code == 0
    assert "adopted an unversioned database" in result.output


def test_cli_hides_passwords_and_fails_cleanly(tmp_path: Path) -> None:
    url = "postgresql+psycopg://scanner:s3cret-pw@127.0.0.1:1/nowhere"
    pytest.importorskip("psycopg")
    result = runner.invoke(app, ["db", "status", "--url", url])
    assert result.exit_code == 1
    assert "s3cret-pw" not in result.output
    assert "***" in result.output
    upgrade = runner.invoke(app, ["db", "upgrade", "--url", url])
    assert upgrade.exit_code == 1
    assert "s3cret-pw" not in upgrade.output


def test_cli_rejects_invalid_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTMESH_MAX_ENTITIES", "not-a-number")
    result = runner.invoke(app, ["db", "status"])
    assert result.exit_code == 1
    assert "invalid TRUSTMESH_* configuration" in result.output


def test_alembic_ini_points_at_the_packaged_migrations() -> None:
    ini = (Path(__file__).resolve().parents[2] / "alembic.ini").read_text("utf-8")
    assert "script_location = trustmesh:migrations" in ini
    assert not (Path(__file__).resolve().parents[2] / "migrations").exists()
