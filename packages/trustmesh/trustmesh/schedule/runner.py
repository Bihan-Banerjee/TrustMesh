"""Run scheduled scans and deliver their alerts.

A run loads the schedule's environment (the stored document, or a fresh live AWS
read with the server's own credentials when live sources are enabled), scores
it, and compares the finding fingerprints with the previous run's. The first run
records a baseline and alerts nothing. Later runs alert on new fingerprints
only, to every enabled integration of the tenant whose ``min_severity`` the path
meets, skipping a fingerprint the integration already received within its
``renotify_days`` (0: never again). A failure in one integration is recorded on
it and does not stop the others.

``run_due`` claims due schedules atomically, so several scheduler replicas can
run side by side; ``serve`` calls it on an interval.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from trustmesh.ir.models import Environment
from trustmesh.monitor.drift import DriftAlert, _summary
from trustmesh.monitor.integrations import (
    SEVERITY_RANK,
    IntegrationError,
    build_notifier,
)
from trustmesh.schedule import store
from trustmesh.schedule.secrets import SecretBox, SecretKeyError
from trustmesh.store.db import Database

LIVE_SOURCES_ENV = "TRUSTMESH_SCHEDULE_LIVE_SOURCES"
Ingest = Callable[[dict[str, Any], str], Environment]


def live_sources_enabled() -> bool:
    return os.environ.get(LIVE_SOURCES_ENV, "") == "1"


def _ingest_aws(source: dict[str, Any], environment_id: str) -> Environment:
    from trustmesh.ingest.live_aws import ingest_live_aws

    return ingest_live_aws(
        profile=source.get("profile"),
        region=source.get("region"),
        environment_id=environment_id,
    )


@dataclass
class Delivery:
    integration_id: str
    kind: str
    sent: int = 0
    skipped: int = 0
    error: str | None = None


@dataclass
class RunResult:
    schedule_id: str
    status: str
    total: int = 0
    new: int = 0
    resolved: int = 0
    baseline: bool = False
    error: str | None = None
    deliveries: list[Delivery] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schedule_id": self.schedule_id,
            "status": self.status,
            "total": self.total,
            "new": self.new,
            "resolved": self.resolved,
            "baseline": self.baseline,
            "error": self.error,
            "deliveries": [d.__dict__ for d in self.deliveries],
        }


def deliver(
    db: Database,
    alert: DriftAlert,
    integrations: list[dict[str, Any]],
    *,
    tenant: str,
    now: datetime,
    client: Any = None,
    dedupe: bool = True,
) -> list[Delivery]:
    """Send ``alert`` to each integration (filtered by severity and the ledger)."""

    out: list[Delivery] = []
    for item in integrations:
        delivery = Delivery(item["id"], item["kind"])
        floor = SEVERITY_RANK.get(item["min_severity"], 3)
        paths = []
        for path in alert.new_paths:
            if SEVERITY_RANK.get(path.severity, 0) < floor or (
                dedupe
                and store.already_notified(
                    db, item["id"], path.fingerprint, item["renotify_days"], now
                )
            ):
                delivery.skipped += 1
            else:
                paths.append(path)
        if paths:
            subset = DriftAlert(
                environment_id=alert.environment_id,
                new_paths=paths,
                resolved_path_ids=alert.resolved_path_ids,
                total_paths=alert.total_paths,
                suppressed=alert.suppressed,
            )
            try:
                build_notifier(item["kind"], item["config"], client).notify(subset)
            except IntegrationError as exc:
                delivery.error = str(exc)
            else:
                delivery.sent = len(paths)
                if dedupe:
                    store.record_notified(
                        db,
                        tenant=tenant,
                        integration_id=item["id"],
                        environment_id=alert.environment_id,
                        sent=[(p.fingerprint, p.severity) for p in paths],
                        now=now,
                    )
            store.record_delivery(db, item["id"], now, delivery.error)
        out.append(delivery)
    return out


def _load(db: Database, schedule: dict[str, Any], ingest: Ingest | None) -> Environment:
    from trustmesh.store.repo import load_environment, save_environment

    source = schedule["source"]
    if source.get("kind") == "aws":
        if not live_sources_enabled():
            raise store.ScheduleError(
                f"live sources are disabled; set {LIVE_SOURCES_ENV}=1 on the scheduler"
            )
        env = (ingest or _ingest_aws)(source, schedule["environment_id"])
        save_environment(db, env, schedule["tenant"])
        return env
    stored = load_environment(db, schedule["environment_id"], schedule["tenant"])
    if stored is None:
        raise store.ScheduleError(f"environment {schedule['environment_id']} not found")
    return stored


def run_schedule(
    db: Database,
    schedule_id: str,
    *,
    now: datetime | None = None,
    box: SecretBox | None = None,
    client: Any = None,
    ingest: Ingest | None = None,
) -> RunResult:
    from trustmesh.risk import score_environment

    moment = store.utc(now or datetime.now(UTC))
    schedule = store.get_schedule(db, schedule_id, None)
    if schedule is None:
        raise store.ScheduleError(f"schedule {schedule_id} not found")
    try:
        env = _load(db, schedule, ingest)
        _, scored = score_environment(env)
    except Exception as exc:
        message = f"{type(exc).__name__}: {exc}"
        store.record_run(db, schedule_id, now=moment, status="error", error=message)
        return RunResult(schedule_id, "error", error=message)

    current = {s.path.fingerprint(): s for s in scored}
    previous = store.previous_fingerprints(db, schedule_id)
    result = RunResult(schedule_id, "ok", total=len(current))
    if previous is None:
        result.baseline = True
    else:
        new = [s for fp, s in current.items() if fp not in previous]
        new.sort(key=lambda s: (-s.risk_score, s.path.source_id))
        result.new = len(new)
        result.resolved = len(previous - set(current))
        if new:
            alert = DriftAlert(
                environment_id=env.environment_id,
                new_paths=[_summary(s) for s in new],
                resolved_path_ids=sorted(previous - set(current)),
                total_paths=len(current),
            )
            try:
                box = box or SecretBox.from_env()
                integrations = store.integration_configs(db, box, schedule["tenant"])
            except SecretKeyError as exc:
                result.status = "error"
                result.error = str(exc)
            else:
                result.deliveries = deliver(
                    db,
                    alert,
                    integrations,
                    tenant=schedule["tenant"],
                    now=moment,
                    client=client,
                )
                if any(d.error for d in result.deliveries):
                    result.status = "partial"
    store.record_run(
        db,
        schedule_id,
        now=moment,
        status=result.status,
        error=result.error
        or "; ".join(d.error for d in result.deliveries if d.error)
        or None,
        summary={
            "total": result.total,
            "new": result.new,
            "resolved": result.resolved,
            "baseline": result.baseline,
        },
        fingerprints=set(current),
    )
    return result


def run_due(
    db: Database,
    *,
    now: datetime | None = None,
    box: SecretBox | None = None,
    client: Any = None,
    ingest: Ingest | None = None,
) -> list[RunResult]:
    moment = store.utc(now or datetime.now(UTC))
    return [
        run_schedule(db, schedule_id, now=moment, box=box, client=client, ingest=ingest)
        for schedule_id in store.claim_due(db, moment)
    ]


def serve(
    db: Database,
    *,
    interval: float = 30.0,
    stop: threading.Event | None = None,
    on_results: Callable[[list[RunResult]], None] | None = None,
    max_ticks: int | None = None,
) -> int:
    """Call :func:`run_due` every ``interval`` seconds until ``stop`` is set."""

    stop = stop or threading.Event()
    ticks = 0
    while not stop.is_set():
        results = run_due(db)
        if on_results is not None:
            on_results(results)
        ticks += 1
        if max_ticks is not None and ticks >= max_ticks:
            break
        stop.wait(interval)
    return ticks
