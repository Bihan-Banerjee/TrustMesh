"""Run lifecycle for job execution: claim, finish, release, reap, and requeue.

Every transition is a conditional update, so concurrent or duplicate workers
cannot corrupt a run:

- :func:`claim_run` moves a run to ``running`` only from an allowed state and
  increments its attempt number, which it returns as a fencing token.
- :func:`finish_run` and :func:`release_run` only apply while the run is still
  ``running`` *and* the caller's attempt is the current one. A worker that timed
  out, or was presumed dead and replaced, has its late result dropped.
- :func:`reap_stale_runs` fails runs that made no progress for a long time (a
  lost worker or queue), so a client polling ``GET /runs/{id}`` always ends.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import CursorResult, exists, func, select, update

from trustmesh.store.db import Database, RunJobRow, RunRow

ACTIVE_STATUSES = ("queued", "running")


def _now() -> datetime:
    return datetime.now(UTC)


def _rowcount(result: Any) -> int:
    return cast(CursorResult[Any], result).rowcount


def claim_run(
    db: Database,
    run_id: str,
    worker: str,
    *,
    kind: str = "analyze",
    takeover: bool = False,
) -> int | None:
    """Mark a run ``running`` for ``worker`` and return its new attempt number.

    Only a ``queued`` run can be claimed, unless ``takeover`` is set: the queue
    redelivered the job because its previous owner stopped heartbeating, so a
    ``running`` run is presumed abandoned and may be taken over. Returns None
    when the run cannot be claimed (unknown, already finished, or owned by a live
    worker), in which case the job should be dropped as a duplicate.
    """

    allowed = ACTIVE_STATUSES if takeover else ("queued",)
    now = _now()
    with db.session() as session:
        result = session.execute(
            update(RunRow)
            .where(RunRow.id == run_id, RunRow.status.in_(allowed))
            .values(status="running")
            .execution_options(synchronize_session=False)
        )
        if _rowcount(result) != 1:
            session.rollback()
            return None
        job = session.get(RunJobRow, run_id)
        if job is None:  # a run created before 1.2.0
            job = RunJobRow(run_id=run_id, kind=kind[:16], attempts=0)
            session.add(job)
        job.attempts = (job.attempts or 0) + 1
        job.claimed_by = worker[:128]
        job.started_at = now
        job.updated_at = now
        attempt = job.attempts
        session.commit()
        return attempt


def _fenced(run_id: str, attempt: int) -> Any:
    return exists().where(RunJobRow.run_id == run_id, RunJobRow.attempts == attempt)


def finish_run(
    db: Database,
    run_id: str,
    attempt: int,
    status: str,
    *,
    findings: dict[str, Any] | None = None,
    error: str | None = None,
) -> bool:
    """Record the outcome of ``attempt``. False when that attempt is no longer current."""

    if status not in ("completed", "failed"):
        raise ValueError(f"not a terminal status: {status}")
    now = _now()
    values: dict[str, Any] = {"status": status, "finished_at": now, "error": error}
    if findings is not None:
        values["findings"] = json.dumps(findings)
    with db.session() as session:
        result = session.execute(
            update(RunRow)
            .where(
                RunRow.id == run_id,
                RunRow.status == "running",
                _fenced(run_id, attempt),
            )
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        if _rowcount(result) != 1:
            session.rollback()
            return False
        session.execute(
            update(RunJobRow).where(RunJobRow.run_id == run_id).values(updated_at=now)
        )
        session.commit()
        return True


def release_run(db: Database, run_id: str, attempt: int, error: str) -> bool:
    """Put a running attempt back to ``queued`` for a retry, keeping the last error."""

    now = _now()
    with db.session() as session:
        result = session.execute(
            update(RunRow)
            .where(
                RunRow.id == run_id,
                RunRow.status == "running",
                _fenced(run_id, attempt),
            )
            .values(status="queued", error=error)
            .execution_options(synchronize_session=False)
        )
        if _rowcount(result) != 1:
            session.rollback()
            return False
        session.execute(
            update(RunJobRow)
            .where(RunJobRow.run_id == run_id)
            .values(updated_at=now, claimed_by=None)
        )
        session.commit()
        return True


def reap_stale_runs(db: Database, stale_after_seconds: float) -> list[str]:
    """Fail queued or running runs with no progress for ``stale_after_seconds``.

    Progress is the last claim, release, or finish of the run's job (or its
    creation). Returns the ids of the runs that were failed.
    """

    now = _now()
    cutoff = now - timedelta(seconds=stale_after_seconds)
    last_activity = func.coalesce(RunJobRow.updated_at, RunRow.created_at)
    reaped: list[str] = []
    with db.session() as session:
        candidates = session.execute(
            select(RunRow.id, RunRow.status)
            .outerjoin(RunJobRow, RunJobRow.run_id == RunRow.id)
            .where(RunRow.status.in_(ACTIVE_STATUSES), last_activity < cutoff)
        ).all()
        for run_id, status in candidates:
            result = session.execute(
                update(RunRow)
                .where(RunRow.id == run_id, RunRow.status == status)
                .values(
                    status="failed",
                    finished_at=now,
                    error=(
                        f"abandoned: no progress for {int(stale_after_seconds)}s while "
                        f"{status} (worker or queue lost)"
                    ),
                )
                .execution_options(synchronize_session=False)
            )
            if _rowcount(result) == 1:
                reaped.append(run_id)
        session.commit()
    return reaped


def requeue_run(db: Database, run_id: str) -> bool:
    """Reset a failed run to ``queued`` with a fresh attempt count."""

    now = _now()
    with db.session() as session:
        result = session.execute(
            update(RunRow)
            .where(RunRow.id == run_id, RunRow.status == "failed")
            .values(status="queued", error=None, finished_at=None, findings=None)
            .execution_options(synchronize_session=False)
        )
        if _rowcount(result) != 1:
            session.rollback()
            return False
        session.execute(
            update(RunJobRow)
            .where(RunJobRow.run_id == run_id)
            .values(attempts=0, claimed_by=None, started_at=None, updated_at=now)
        )
        session.commit()
        return True
