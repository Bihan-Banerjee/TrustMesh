"""Persistence for schedules, integrations and the notification ledger."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, update

from trustmesh.monitor.integrations import KINDS, SEVERITY_RANK, redact, validate_config
from trustmesh.schedule.cron import Cron
from trustmesh.schedule.secrets import SecretBox
from trustmesh.store.db import Database, IntegrationRow, NotificationRow, ScheduleRow

SOURCE_KINDS = ("environment", "aws")


class ScheduleError(ValueError):
    """A schedule or integration request that cannot be honored."""


def utc(moment: datetime) -> datetime:
    """Aware UTC (SQLite hands back naive datetimes even for timezone columns)."""

    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def _iso(moment: datetime | None) -> str | None:
    return utc(moment).isoformat() if moment is not None else None


def check_source(source: dict[str, Any] | None) -> dict[str, Any]:
    source = dict(source or {"kind": "environment"})
    kind = source.get("kind", "environment")
    if kind not in SOURCE_KINDS:
        raise ScheduleError(f"unknown source kind {kind!r} ({'|'.join(SOURCE_KINDS)})")
    allowed = {"kind"} | ({"profile", "region"} if kind == "aws" else set())
    extra = sorted(set(source) - allowed)
    if extra:
        raise ScheduleError(f"unknown source settings: {', '.join(extra)}")
    return {"kind": kind, **{k: str(v) for k, v in source.items() if k != "kind" and v}}


def check_severity(value: str) -> str:
    lowered = value.lower()
    if lowered not in SEVERITY_RANK:
        raise ScheduleError("min_severity must be critical|high|medium|low")
    return lowered


def _schedule_dict(row: ScheduleRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "tenant": row.tenant,
        "name": row.name,
        "environment_id": row.environment_id,
        "cron": row.cron,
        "source": json.loads(row.source),
        "enabled": bool(row.enabled),
        "next_run_at": _iso(row.next_run_at),
        "last_run_at": _iso(row.last_run_at),
        "last_status": row.last_status,
        "last_error": row.last_error,
        "last_summary": json.loads(row.last_summary) if row.last_summary else None,
    }


def create_schedule(
    db: Database,
    *,
    tenant: str,
    environment_id: str,
    cron: str,
    name: str | None = None,
    source: dict[str, Any] | None = None,
    enabled: bool = True,
    now: datetime | None = None,
) -> dict[str, Any]:
    parsed = Cron.parse(cron)
    clean = check_source(source)
    moment = utc(now or datetime.now(UTC))
    row = ScheduleRow(
        id=uuid.uuid4().hex,
        tenant=tenant,
        name=name or f"{environment_id} ({parsed.expression})",
        environment_id=environment_id,
        cron=parsed.expression,
        source=json.dumps(clean, sort_keys=True),
        enabled=enabled,
        next_run_at=parsed.next_after(moment),
        created_at=moment,
    )
    with db.session() as session:
        session.add(row)
        session.commit()
        return _schedule_dict(row)


def list_schedules(db: Database, tenant: str | None) -> list[dict[str, Any]]:
    with db.session() as session:
        query = select(ScheduleRow).order_by(ScheduleRow.created_at, ScheduleRow.id)
        if tenant is not None:
            query = query.where(ScheduleRow.tenant == tenant)
        return [_schedule_dict(r) for r in session.scalars(query)]


def _get(session: Any, model: Any, item_id: str, tenant: str | None) -> Any:
    row = session.get(model, item_id)
    if row is None or (tenant is not None and row.tenant != tenant):
        return None
    return row


def get_schedule(
    db: Database, schedule_id: str, tenant: str | None
) -> dict[str, Any] | None:
    with db.session() as session:
        row = _get(session, ScheduleRow, schedule_id, tenant)
        return _schedule_dict(row) if row is not None else None


def update_schedule(
    db: Database,
    schedule_id: str,
    tenant: str | None,
    *,
    cron: str | None = None,
    name: str | None = None,
    enabled: bool | None = None,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    with db.session() as session:
        row = _get(session, ScheduleRow, schedule_id, tenant)
        if row is None:
            return None
        if cron is not None:
            row.cron = Cron.parse(cron).expression
        if name is not None:
            row.name = name
        if enabled is not None:
            row.enabled = enabled
        if cron is not None or enabled:
            row.next_run_at = Cron.parse(row.cron).next_after(
                utc(now or datetime.now(UTC))
            )
        session.commit()
        return _schedule_dict(row)


def delete_schedule(db: Database, schedule_id: str, tenant: str | None) -> bool:
    with db.session() as session:
        row = _get(session, ScheduleRow, schedule_id, tenant)
        if row is None:
            return False
        session.delete(row)
        session.commit()
        return True


def claim_due(db: Database, now: datetime) -> list[str]:
    """Claim the schedules due at ``now`` by advancing their next run atomically.

    The update only succeeds while ``next_run_at`` still holds the value that was
    read, so two schedulers (two replicas) never run the same occurrence.
    """

    moment = utc(now)
    claimed: list[str] = []
    with db.session() as session:
        due = session.scalars(
            select(ScheduleRow).where(
                ScheduleRow.enabled.is_(True), ScheduleRow.next_run_at <= moment
            )
        ).all()
        for row in due:
            following = Cron.parse(row.cron).next_after(moment)
            result = session.execute(
                update(ScheduleRow)
                .where(
                    ScheduleRow.id == row.id, ScheduleRow.next_run_at == row.next_run_at
                )
                .values(next_run_at=following)
            )
            if getattr(result, "rowcount", 0) == 1:
                claimed.append(row.id)
        session.commit()
    return claimed


def previous_fingerprints(db: Database, schedule_id: str) -> set[str] | None:
    with db.session() as session:
        row = session.get(ScheduleRow, schedule_id)
        if row is None or row.fingerprints is None:
            return None
        return set(json.loads(row.fingerprints))


def record_run(
    db: Database,
    schedule_id: str,
    *,
    now: datetime,
    status: str,
    error: str | None = None,
    summary: dict[str, Any] | None = None,
    fingerprints: set[str] | None = None,
) -> None:
    with db.session() as session:
        row = session.get(ScheduleRow, schedule_id)
        if row is None:
            return
        row.last_run_at = utc(now)
        row.last_status = status
        row.last_error = error
        if summary is not None:
            row.last_summary = json.dumps(summary, sort_keys=True)
        if fingerprints is not None:
            row.fingerprints = json.dumps(sorted(fingerprints))
        session.commit()


def _split_config(
    kind: str, config: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    secret_names = {f.name for f in KINDS[kind] if f.secret}
    public = {k: v for k, v in config.items() if k not in secret_names}
    secret = {k: v for k, v in config.items() if k in secret_names}
    return public, secret


def _integration_dict(row: IntegrationRow) -> dict[str, Any]:
    secret_names = [f.name for f in KINDS.get(row.kind, ()) if f.secret]
    config = {**json.loads(row.settings), **dict.fromkeys(secret_names, "")}
    return {
        "id": row.id,
        "tenant": row.tenant,
        "kind": row.kind,
        "name": row.name,
        "config": redact(row.kind, config),
        "min_severity": row.min_severity,
        "renotify_days": row.renotify_days,
        "enabled": bool(row.enabled),
        "last_delivery_at": _iso(row.last_delivery_at),
        "last_error": row.last_error,
    }


def create_integration(
    db: Database,
    box: SecretBox,
    *,
    tenant: str,
    kind: str,
    name: str,
    config: dict[str, Any],
    min_severity: str = "high",
    renotify_days: int = 7,
) -> dict[str, Any]:
    clean = validate_config(kind, config)
    if renotify_days < 0:
        raise ScheduleError("renotify_days must be 0 (never) or more")
    public, secret = _split_config(kind, clean)
    row = IntegrationRow(
        id=uuid.uuid4().hex,
        tenant=tenant,
        kind=kind,
        name=name,
        settings=json.dumps(public, sort_keys=True),
        secret=box.encrypt(secret),
        min_severity=check_severity(min_severity),
        renotify_days=renotify_days,
        enabled=True,
    )
    with db.session() as session:
        session.add(row)
        session.commit()
        return _integration_dict(row)


def list_integrations(db: Database, tenant: str | None) -> list[dict[str, Any]]:
    with db.session() as session:
        query = select(IntegrationRow).order_by(
            IntegrationRow.created_at, IntegrationRow.id
        )
        if tenant is not None:
            query = query.where(IntegrationRow.tenant == tenant)
        return [_integration_dict(r) for r in session.scalars(query)]


def delete_integration(db: Database, integration_id: str, tenant: str | None) -> bool:
    with db.session() as session:
        row = _get(session, IntegrationRow, integration_id, tenant)
        if row is None:
            return False
        session.delete(row)
        session.commit()
        return True


def integration_configs(
    db: Database, box: SecretBox, tenant: str, integration_id: str | None = None
) -> list[dict[str, Any]]:
    """Enabled integrations of a tenant with their secrets decrypted (for delivery)."""

    with db.session() as session:
        query = select(IntegrationRow).where(IntegrationRow.tenant == tenant)
        if integration_id is not None:
            query = query.where(IntegrationRow.id == integration_id)
        else:
            query = query.where(IntegrationRow.enabled.is_(True))
        rows = session.scalars(query.order_by(IntegrationRow.id)).all()
        return [
            {
                "id": r.id,
                "kind": r.kind,
                "name": r.name,
                "min_severity": r.min_severity,
                "renotify_days": r.renotify_days,
                "config": {**json.loads(r.settings), **box.decrypt(r.secret)},
            }
            for r in rows
        ]


def record_delivery(
    db: Database, integration_id: str, now: datetime, error: str | None
) -> None:
    with db.session() as session:
        row = session.get(IntegrationRow, integration_id)
        if row is None:
            return
        if error is None:
            row.last_delivery_at = utc(now)
        row.last_error = error
        session.commit()


def rotate_secrets(db: Database, box: SecretBox) -> int:
    """Re-encrypt every stored integration secret with the newest key."""

    with db.session() as session:
        rows = session.scalars(select(IntegrationRow)).all()
        for row in rows:
            row.secret = box.rotate(row.secret)
        session.commit()
        return len(rows)


def already_notified(
    db: Database, integration_id: str, fingerprint: str, renotify_days: int, now: datetime
) -> bool:
    """Whether this fingerprint went to this integration recently enough to skip.

    ``renotify_days`` 0 means never again; otherwise a finding still open after
    that many days is sent once more.
    """

    with db.session() as session:
        query = select(NotificationRow.sent_at).where(
            NotificationRow.integration_id == integration_id,
            NotificationRow.fingerprint == fingerprint,
        )
        times = [utc(t) for t in session.scalars(query)]
    if not times:
        return False
    if renotify_days == 0:
        return True
    return max(times) > utc(now) - timedelta(days=renotify_days)


def record_notified(
    db: Database,
    *,
    tenant: str,
    integration_id: str,
    environment_id: str,
    sent: list[tuple[str, str]],
    now: datetime,
) -> None:
    with db.session() as session:
        for fingerprint, severity in sent:
            session.add(
                NotificationRow(
                    tenant=tenant,
                    integration_id=integration_id,
                    fingerprint=fingerprint,
                    environment_id=environment_id,
                    severity=severity,
                    sent_at=utc(now),
                )
            )
        session.commit()
