"""Schema migrations: upgrade, inspect, and adopt databases.

The service creates missing tables on startup (``create_all``), so a database it
created has every table but no Alembic version. Running ``alembic upgrade head`` on
such a database fails, because the first migration creates tables that exist.

:func:`upgrade_database` handles that case: an unversioned database that already
holds TrustMesh tables is stamped at the baseline revision, then upgraded. Later
migrations tolerate tables the service created. The whole operation runs in one
transaction and, on Postgres, under an advisory lock, so several pods may run it at
once (for example as init containers) and exactly one does the work.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy.pool import NullPool

SCRIPT_LOCATION = "trustmesh:migrations"
# The revision whose schema matches what any 1.x service creates on its own.
BASELINE = "0001_initial"
# Tables that mark a database as TrustMesh's even without an Alembic version.
MARKER_TABLE = "environments"
# Arbitrary, stable key for pg_advisory_xact_lock ("TMESH" in ASCII).
ADVISORY_LOCK_KEY = 0x544D455348


@dataclass(frozen=True)
class MigrationStatus:
    """Where a database stands relative to the migrations shipped with this build."""

    current: str | None
    head: str
    unversioned_tables: bool

    @property
    def up_to_date(self) -> bool:
        return self.current == self.head


@dataclass(frozen=True)
class UpgradeResult:
    before: str | None
    after: str | None
    adopted: bool

    @property
    def changed(self) -> bool:
        return self.before != self.after


def alembic_config(url: str | None = None) -> Config:
    """An Alembic config for the packaged migrations (no alembic.ini needed)."""

    config = Config()
    config.set_main_option("script_location", SCRIPT_LOCATION)
    if url:
        config.set_main_option("sqlalchemy.url", url)
    return config


def head_revision() -> str:
    head = ScriptDirectory.from_config(alembic_config()).get_current_head()
    if head is None:  # the package always ships migrations
        raise RuntimeError("no migrations found in trustmesh/migrations")
    return head


def _url(url: str | None) -> str:
    if url:
        return url
    from trustmesh.config import get_settings

    return get_settings().database_url


def _engine(url: str, connect_timeout: int | None = None) -> sa.Engine:
    connect_args: dict[str, object] = {}
    if connect_timeout is not None and url.startswith("postgresql"):
        connect_args["connect_timeout"] = connect_timeout
    return sa.create_engine(
        url, poolclass=NullPool, future=True, connect_args=connect_args
    )


def migration_status(
    url: str | None = None, *, connect_timeout: int | None = None
) -> MigrationStatus:
    """Compare the database's revision with the newest shipped migration.

    ``connect_timeout`` (seconds, Postgres only) bounds how long an unreachable
    server can block, for diagnostics such as ``trustmesh doctor``.
    """

    engine = _engine(_url(url), connect_timeout)
    try:
        with engine.connect() as connection:
            current = MigrationContext.configure(connection).get_current_revision()
            tables = set(sa.inspect(connection).get_table_names())
    finally:
        engine.dispose()
    return MigrationStatus(
        current=current,
        head=head_revision(),
        unversioned_tables=current is None and MARKER_TABLE in tables,
    )


def upgrade_database(url: str | None = None, revision: str = "head") -> UpgradeResult:
    """Bring the database to ``revision``, adopting a service-created database."""

    resolved = _url(url)
    config = alembic_config(resolved)
    engine = _engine(resolved)
    try:
        with engine.begin() as connection:
            _serialize_upgrades(connection)
            config.attributes["connection"] = connection
            before = MigrationContext.configure(connection).get_current_revision()
            tables = set(sa.inspect(connection).get_table_names())
            adopted = before is None and MARKER_TABLE in tables
            if adopted:
                command.stamp(config, BASELINE)
            command.upgrade(config, revision)
            after = MigrationContext.configure(connection).get_current_revision()
    finally:
        engine.dispose()
    return UpgradeResult(before=before, after=after, adopted=adopted)


def _serialize_upgrades(connection: Any) -> None:
    """On Postgres, make concurrent upgraders wait for each other.

    The advisory lock is held until the transaction ends. SQLite serializes
    writers on its own, so other dialects need nothing here.
    """

    if connection.dialect.name == "postgresql":
        connection.execute(
            sa.text("SELECT pg_advisory_xact_lock(:key)"),
            {"key": ADVISORY_LOCK_KEY},
        )
