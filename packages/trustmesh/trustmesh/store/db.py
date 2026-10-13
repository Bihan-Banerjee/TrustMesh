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

from sqlalchemy import DateTime, ForeignKey, String, Text, create_engine, event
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
