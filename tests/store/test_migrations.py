"""The Alembic migration builds (and tears down) the full schema."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("alembic")

import sqlalchemy as sa
from alembic import command
from alembic.config import Config

ROOT = Path(__file__).resolve().parents[2]
TABLES = {
    "environments",
    "runs",
    "run_jobs",
    "remediations",
    "snapshots",
    "audit_events",
    "schedules",
    "integrations",
    "notifications",
}


def _config(url: str) -> Config:
    """The repository's alembic.ini, which points at the packaged migrations."""

    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url)
    return cfg


def test_migration_round_trips(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'migrate.db'}"
    cfg = _config(url)

    command.upgrade(cfg, "head")
    inspector = sa.inspect(sa.create_engine(url))
    assert set(inspector.get_table_names()) >= TABLES
    assert "tenant" in {c["name"] for c in inspector.get_columns("environments")}
    assert "tenant" in {c["name"] for c in inspector.get_columns("runs")}

    command.downgrade(cfg, "base")
    remaining = set(sa.inspect(sa.create_engine(url)).get_table_names())
    assert not (TABLES & remaining)


def test_migrated_schema_matches_the_orm(tmp_path: Path) -> None:
    """A database built by Alembic must pass the service's startup schema check."""

    from trustmesh.store import Database

    url = f"sqlite:///{tmp_path / 'orm.db'}"
    command.upgrade(_config(url), "head")
    assert Database(url=url).schema_problems() == []


def test_upgrade_tolerates_table_created_by_the_service(tmp_path: Path) -> None:
    """The service may create audit_events before the migration runs."""

    from trustmesh.store import Database

    url = f"sqlite:///{tmp_path / 'race.db'}"
    cfg = _config(url)
    command.upgrade(cfg, "0001_initial")
    Database(url=url)  # create_all adds audit_events
    command.upgrade(cfg, "head")
    assert "audit_events" in sa.inspect(sa.create_engine(url)).get_table_names()
