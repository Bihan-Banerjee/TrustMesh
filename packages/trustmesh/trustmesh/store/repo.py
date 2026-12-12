"""Repository functions over the persistence layer.

Thin, typed helpers the API and worker call so they never write SQL inline. All
JSON payloads (environments, findings, plans) are stored as text and parsed at
the edges.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from trustmesh.ir.models import Environment
from trustmesh.store.db import (
    AuditEventRow,
    Database,
    EnvironmentRow,
    RemediationRow,
    RunJobRow,
    RunRow,
    SnapshotRow,
)


class TenantConflict(Exception):
    """Raised when a write would cross a tenant boundary."""


def save_environment(db: Database, env: Environment, tenant: str = "default") -> str:
    with db.session() as session:
        row = session.get(EnvironmentRow, env.environment_id)
        document = env.model_dump_json(exclude_none=True)
        if row is None:
            row = EnvironmentRow(
                id=env.environment_id,
                tenant=tenant,
                name=env.name,
                captured_at=env.captured_at,
                document=document,
            )
            session.add(row)
        else:
            if row.tenant != tenant:
                raise TenantConflict(
                    f"environment {env.environment_id} belongs to another tenant"
                )
            row.name = env.name
            row.captured_at = env.captured_at
            row.document = document
        session.commit()
        return env.environment_id


def load_environment(
    db: Database, environment_id: str, tenant: str | None = None
) -> Environment | None:
    with db.session() as session:
        row = session.get(EnvironmentRow, environment_id)
        if row is None:
            return None
        if tenant is not None and row.tenant != tenant:
            return None
        return Environment.model_validate_json(row.document)


def list_environments(db: Database, tenant: str | None = None) -> list[dict[str, Any]]:
    """Return environment summaries, scoped to a tenant when given."""

    with db.session() as session:
        query = session.query(EnvironmentRow)
        if tenant is not None:
            query = query.filter(EnvironmentRow.tenant == tenant)
        rows = query.order_by(EnvironmentRow.created_at).all()
        return [
            {
                "id": row.id,
                "name": row.name,
                "captured_at": row.captured_at,
                "created_at": row.created_at.isoformat() if row.created_at else None,
            }
            for row in rows
        ]


def create_run(
    db: Database,
    run_id: str,
    environment_id: str,
    tenant: str = "default",
    kind: str = "analyze",
) -> None:
    """Create a queued run and its job bookkeeping row."""

    with db.session() as session:
        session.add(
            RunRow(
                id=run_id,
                environment_id=environment_id,
                tenant=tenant,
                status="queued",
            )
        )
        session.flush()  # the run row must exist before the job row references it
        session.add(RunJobRow(run_id=run_id, kind=kind[:16], attempts=0))
        session.commit()


def set_run_status(
    db: Database,
    run_id: str,
    status: str,
    *,
    findings: dict[str, Any] | None = None,
    error: str | None = None,
) -> None:
    with db.session() as session:
        row = session.get(RunRow, run_id)
        if row is None:
            return
        row.status = status
        if findings is not None:
            row.findings = json.dumps(findings)
        if error is not None:
            row.error = error
        if status in ("completed", "failed"):
            row.finished_at = datetime.now(UTC)
        session.commit()


def get_run(
    db: Database, run_id: str, tenant: str | None = None
) -> dict[str, Any] | None:
    with db.session() as session:
        row = session.get(RunRow, run_id)
        if row is None:
            return None
        if tenant is not None and row.tenant != tenant:
            return None
        job = session.get(RunJobRow, run_id)
        return {
            "id": row.id,
            "environment_id": row.environment_id,
            "status": row.status,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "finished_at": row.finished_at.isoformat() if row.finished_at else None,
            "findings": json.loads(row.findings) if row.findings else None,
            "error": row.error,
            # Runs created before 1.2.0 have no job row.
            "kind": job.kind if job is not None else None,
            "attempts": job.attempts if job is not None else 0,
        }


def save_snapshot(db: Database, environment: Environment) -> str:
    """Persist a point-in-time capture, keyed by environment id and capture time."""

    captured_at = environment.captured_at or ""
    snapshot_id = f"{environment.environment_id}@{captured_at}"
    with db.session() as session:
        row = session.get(SnapshotRow, snapshot_id)
        document = environment.model_dump_json(exclude_none=True)
        if row is None:
            session.add(
                SnapshotRow(
                    id=snapshot_id,
                    environment_id=environment.environment_id,
                    captured_at=captured_at,
                    document=document,
                )
            )
        else:
            row.document = document
        session.commit()
        return snapshot_id


def list_snapshots(db: Database, environment_id: str) -> list[Environment]:
    """Return an environment's snapshots ordered by capture time."""

    with db.session() as session:
        rows = (
            session.query(SnapshotRow)
            .filter(SnapshotRow.environment_id == environment_id)
            .order_by(SnapshotRow.captured_at)
            .all()
        )
        return [Environment.model_validate_json(row.document) for row in rows]


def save_remediation(
    db: Database, rem_id: str, environment_id: str, plan: dict[str, Any]
) -> None:
    with db.session() as session:
        session.add(
            RemediationRow(
                id=rem_id, environment_id=environment_id, plan=json.dumps(plan)
            )
        )
        session.commit()


def record_audit_event(
    db: Database,
    *,
    tenant: str,
    method: str,
    route: str,
    status: int,
    key_id: str | None = None,
    environment_id: str | None = None,
    request_id: str | None = None,
    client_ip: str | None = None,
    duration_ms: float = 0.0,
) -> None:
    """Append one audit event."""

    with db.session() as session:
        session.add(
            AuditEventRow(
                tenant=tenant[:128],
                key_id=key_id,
                method=method[:16],
                route=route[:256],
                status=status,
                environment_id=environment_id[:256] if environment_id else None,
                request_id=request_id[:64] if request_id else None,
                client_ip=client_ip[:64] if client_ip else None,
                duration_ms=duration_ms,
            )
        )
        session.commit()


def list_audit_events(
    db: Database, tenant: str, limit: int = 100, offset: int = 0
) -> tuple[list[dict[str, Any]], int]:
    """A tenant's audit events, newest first, with the total count."""

    with db.session() as session:
        query = session.query(AuditEventRow).filter(AuditEventRow.tenant == tenant)
        total = query.count()
        rows = (
            query.order_by(AuditEventRow.created_at.desc(), AuditEventRow.id.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )
        return [
            {
                "id": row.id,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "tenant": row.tenant,
                "key_id": row.key_id,
                "method": row.method,
                "route": row.route,
                "status": row.status,
                "environment_id": row.environment_id,
                "request_id": row.request_id,
                "client_ip": row.client_ip,
                "duration_ms": row.duration_ms,
            }
            for row in rows
        ], total
