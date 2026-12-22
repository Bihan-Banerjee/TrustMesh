"""Database engine and ORM models for persisting analyses.

Uses SQLAlchemy 2.0 with SQLite by default so the service runs with no external
dependencies; set ``TRUSTMESH_DATABASE_URL`` to a Postgres URL in production. The
schema records environments, analysis runs (with status and results), and
remediation plans, which is what the API and the temporal snapshot store build on.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    create_engine,
    event,
    inspect,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)

DEFAULT_URL = "sqlite:///trustmesh.db"


class SchemaOutOfDateError(RuntimeError):
    """The database has tables from an older TrustMesh schema.

    ``create_all`` only creates missing tables; it never adds columns to tables
    that already exist. Rather than failing every request with a 500, the service
    refuses to start and says how to fix it.
    """

    def __init__(self, url: str, problems: list[str]) -> None:
        self.problems = problems
        super().__init__(
            f"database {_redact(url)} has an outdated schema "
            f"(missing: {', '.join(problems)}). Run 'alembic upgrade head' to migrate "
            "it, or for a disposable local SQLite database, delete the file so it is "
            "recreated."
        )


def _redact(url: str) -> str:
    """Hide any password in a database URL before it reaches a log or error."""

    from sqlalchemy.engine import make_url

    try:
        return make_url(url).render_as_string(hide_password=True)
    except Exception:
        return "<database>"


def _now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class EnvironmentRow(Base):
    __tablename__ = "environments"

    id: Mapped[str] = mapped_column(String(256), primary_key=True)
    tenant: Mapped[str] = mapped_column(String(128), default="default", index=True)
    name: Mapped[str] = mapped_column(String(512), default="")
    captured_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    document: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    runs: Mapped[list[RunRow]] = relationship(back_populates="environment")


class RunRow(Base):
    __tablename__ = "runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    environment_id: Mapped[str] = mapped_column(ForeignKey("environments.id"))
    tenant: Mapped[str] = mapped_column(String(128), default="default", index=True)
    status: Mapped[str] = mapped_column(String(32), default="queued")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    findings: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    environment: Mapped[EnvironmentRow] = relationship(back_populates="runs")


class RunJobRow(Base):
    """Execution bookkeeping for a run: its job kind, attempts, and current owner.

    Kept in its own table (rather than new columns on ``runs``) so a database
    from an earlier 1.x release gains it automatically, with no migration step.
    ``attempts`` doubles as a fencing token: a worker may only record a result
    for the attempt it claimed, so a timed-out or presumed-dead worker that
    finishes late cannot overwrite a newer attempt.
    """

    __tablename__ = "run_jobs"

    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), default="analyze")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    claimed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class RemediationRow(Base):
    __tablename__ = "remediations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    environment_id: Mapped[str] = mapped_column(ForeignKey("environments.id"))
    plan: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class SnapshotRow(Base):
    """A point-in-time capture of an environment, for temporal drift analysis."""

    __tablename__ = "snapshots"

    id: Mapped[str] = mapped_column(String(96), primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(256), index=True)
    captured_at: Mapped[str] = mapped_column(String(64))
    document: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AuditEventRow(Base):
    """One API request: who (tenant, key id) did what (method, route) to what.

    Written for every non-ops request, including rejected ones (401, 413, 429),
    so the trail also shows attempts. Failed authentications are recorded under
    the reserved tenant ``_unauthenticated``.
    """

    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_events_tenant_created", "tenant", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant: Mapped[str] = mapped_column(String(128))
    key_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    method: Mapped[str] = mapped_column(String(16))
    route: Mapped[str] = mapped_column(String(256))
    status: Mapped[int] = mapped_column(Integer)
    environment_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ScheduleRow(Base):
    """A tenant's recurring scan of one environment (Phase 14 scheduled scans)."""

    __tablename__ = "schedules"
    __table_args__ = (Index("ix_schedules_due", "enabled", "next_run_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant: Mapped[str] = mapped_column(String(128), index=True)
    name: Mapped[str] = mapped_column(String(256))
    environment_id: Mapped[str] = mapped_column(String(256))
    cron: Mapped[str] = mapped_column(String(128))
    source: Mapped[str] = mapped_column(Text, default='{"kind": "environment"}')
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_run_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    fingerprints: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class IntegrationRow(Base):
    """An alert destination. Secret fields are stored only as a Fernet token."""

    __tablename__ = "integrations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant: Mapped[str] = mapped_column(String(128), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(256))
    settings: Mapped[str] = mapped_column(Text, default="{}")
    secret: Mapped[str] = mapped_column(Text)
    min_severity: Mapped[str] = mapped_column(String(16), default="high")
    renotify_days: Mapped[int] = mapped_column(Integer, default=7)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_delivery_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class NotificationRow(Base):
    """One finding fingerprint delivered to one integration (the dedupe ledger)."""

    __tablename__ = "notifications"
    __table_args__ = (
        Index(
            "ix_notifications_integration_fingerprint", "integration_id", "fingerprint"
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant: Mapped[str] = mapped_column(String(128))
    integration_id: Mapped[str] = mapped_column(String(32))
    fingerprint: Mapped[str] = mapped_column(String(64))
    environment_id: Mapped[str] = mapped_column(String(256))
    severity: Mapped[str] = mapped_column(String(16))
    sent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Database:
    """Owns the engine and session factory, and creates the schema."""

    def __init__(self, url: str | None = None) -> None:
        self.url = url or os.environ.get("TRUSTMESH_DATABASE_URL", DEFAULT_URL)
        connect_args = (
            {"check_same_thread": False} if self.url.startswith("sqlite") else {}
        )
        self.engine = create_engine(self.url, future=True, connect_args=connect_args)
        if self.url.startswith("sqlite"):
            _enable_sqlite_concurrency(self.engine)
        self._session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)
        Base.metadata.create_all(self.engine)
        problems = self.schema_problems()
        if problems:
            raise SchemaOutOfDateError(self.url, problems)

    def schema_problems(self) -> list[str]:
        """``table`` or ``table.column`` entries the ORM expects but the DB lacks."""

        inspector = inspect(self.engine)
        existing = set(inspector.get_table_names())
        problems: list[str] = []
        for table in Base.metadata.sorted_tables:
            if table.name not in existing:
                problems.append(table.name)
                continue
            have = {column["name"] for column in inspector.get_columns(table.name)}
            problems.extend(
                f"{table.name}.{column.name}"
                for column in table.columns
                if column.name not in have
            )
        return problems

    def session(self) -> Session:
        return self._session_factory()


def _enable_sqlite_concurrency(engine: Engine) -> None:
    """Make file-backed SQLite tolerate the worker pool's concurrent writers.

    Write-ahead logging lets readers and a writer coexist, and a busy timeout
    makes a competing writer wait for the lock instead of failing immediately
    with ``database is locked``. Both are no-ops for an in-memory database.
    """

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=5000")
        finally:
            cursor.close()
