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
from trustmesh.store.db import Database, EnvironmentRow, RemediationRow, RunRow


def save_environment(db: Database, env: Environment) -> str:
    with db.session() as session:
        row = session.get(EnvironmentRow, env.environment_id)
        document = env.model_dump_json(exclude_none=True)
        if row is None:
            row = EnvironmentRow(
                id=env.environment_id,
                name=env.name,
                captured_at=env.captured_at,
                document=document,
            )
            session.add(row)
        else:
            row.name = env.name
            row.captured_at = env.captured_at
            row.document = document
        session.commit()
        return env.environment_id


def load_environment(db: Database, environment_id: str) -> Environment | None:
    with db.session() as session:
        row = session.get(EnvironmentRow, environment_id)
        if row is None:
            return None
        return Environment.model_validate_json(row.document)


def create_run(db: Database, run_id: str, environment_id: str) -> None:
    with db.session() as session:
        session.add(RunRow(id=run_id, environment_id=environment_id, status="queued"))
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


def get_run(db: Database, run_id: str) -> dict[str, Any] | None:
    with db.session() as session:
        row = session.get(RunRow, run_id)
        if row is None:
            return None
        return {
            "id": row.id,
            "environment_id": row.environment_id,
            "status": row.status,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "finished_at": row.finished_at.isoformat() if row.finished_at else None,
            "findings": json.loads(row.findings) if row.findings else None,
            "error": row.error,
        }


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
