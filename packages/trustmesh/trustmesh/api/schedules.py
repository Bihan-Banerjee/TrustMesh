"""API routes for scheduled scans and alert integrations (tenant scoped).

- ``GET/POST /schedules``, ``GET/PATCH/DELETE /schedules/{id}``,
  ``POST /schedules/{id}/run`` (run now, synchronously)
- ``GET/POST /integrations``, ``DELETE /integrations/{id}``,
  ``POST /integrations/{id}/test`` (send a harmless sample alert)

Integration secrets are write-only: the API stores them encrypted and lists them
masked. A schedule may use a live source only when the scheduler allows it
(``TRUSTMESH_SCHEDULE_LIVE_SOURCES=1``), since it scans with the server's own
cloud identity.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from trustmesh.store.db import Database


class ScheduleSource(BaseModel):
    kind: Literal["environment", "aws"] = "environment"
    profile: str | None = None
    region: str | None = None


class ScheduleCreate(BaseModel):
    environment_id: str
    cron: str
    name: str | None = None
    source: ScheduleSource = Field(default_factory=ScheduleSource)
    enabled: bool = True


class ScheduleUpdate(BaseModel):
    cron: str | None = None
    name: str | None = None
    enabled: bool | None = None


class IntegrationCreate(BaseModel):
    kind: str
    name: str
    config: dict[str, Any]
    min_severity: str = "high"
    renotify_days: int = 7


def register(
    app: FastAPI, database: Database, current_tenant: Callable[..., str]
) -> None:
    from trustmesh.monitor.integrations import IntegrationError
    from trustmesh.schedule import runner, store
    from trustmesh.schedule.cron import CronError
    from trustmesh.schedule.secrets import SecretBox, SecretKeyError

    def _box() -> SecretBox:
        try:
            return SecretBox.from_env()
        except SecretKeyError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/schedules", tags=["schedules"])
    def list_schedules(tenant: str = Depends(current_tenant)) -> dict[str, Any]:
        return {"schedules": store.list_schedules(database, tenant)}

    @app.post("/schedules", status_code=201, tags=["schedules"])
    def create_schedule(
        body: ScheduleCreate, tenant: str = Depends(current_tenant)
    ) -> dict[str, Any]:
        from trustmesh.store.repo import load_environment

        source = body.source.model_dump(exclude_none=True)
        if source["kind"] == "environment":
            if load_environment(database, body.environment_id, tenant) is None:
                raise HTTPException(status_code=404, detail="environment not found")
        elif not runner.live_sources_enabled():
            raise HTTPException(
                status_code=422,
                detail=f"live sources are disabled ({runner.LIVE_SOURCES_ENV})",
            )
        try:
            return store.create_schedule(
                database,
                tenant=tenant,
                environment_id=body.environment_id,
                cron=body.cron,
                name=body.name,
                source=source,
                enabled=body.enabled,
            )
        except (CronError, store.ScheduleError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/schedules/{schedule_id}", tags=["schedules"])
    def read_schedule(
        schedule_id: str, tenant: str = Depends(current_tenant)
    ) -> dict[str, Any]:
        item = store.get_schedule(database, schedule_id, tenant)
        if item is None:
            raise HTTPException(status_code=404, detail="schedule not found")
        return item

    @app.patch("/schedules/{schedule_id}", tags=["schedules"])
    def update_schedule(
        schedule_id: str, body: ScheduleUpdate, tenant: str = Depends(current_tenant)
    ) -> dict[str, Any]:
        try:
            item = store.update_schedule(
                database,
                schedule_id,
                tenant,
                cron=body.cron,
                name=body.name,
                enabled=body.enabled,
            )
        except CronError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if item is None:
            raise HTTPException(status_code=404, detail="schedule not found")
        return item

    @app.delete("/schedules/{schedule_id}", status_code=204, tags=["schedules"])
    def delete_schedule(schedule_id: str, tenant: str = Depends(current_tenant)) -> None:
        if not store.delete_schedule(database, schedule_id, tenant):
            raise HTTPException(status_code=404, detail="schedule not found")

    @app.post("/schedules/{schedule_id}/run", tags=["schedules"])
    def run_schedule(
        schedule_id: str, tenant: str = Depends(current_tenant)
    ) -> dict[str, Any]:
        if store.get_schedule(database, schedule_id, tenant) is None:
            raise HTTPException(status_code=404, detail="schedule not found")
        client = getattr(app.state, "integration_client", None)
        return runner.run_schedule(database, schedule_id, client=client).to_dict()

    @app.get("/integrations", tags=["schedules"])
    def list_integrations(tenant: str = Depends(current_tenant)) -> dict[str, Any]:
        return {"integrations": store.list_integrations(database, tenant)}

    @app.post("/integrations", status_code=201, tags=["schedules"])
    def create_integration(
        body: IntegrationCreate, tenant: str = Depends(current_tenant)
    ) -> dict[str, Any]:
        box = _box()
        try:
            return store.create_integration(
                database,
                box,
                tenant=tenant,
                kind=body.kind,
                name=body.name,
                config=body.config,
                min_severity=body.min_severity,
                renotify_days=body.renotify_days,
            )
        except (IntegrationError, store.ScheduleError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.delete("/integrations/{integration_id}", status_code=204, tags=["schedules"])
    def delete_integration(
        integration_id: str, tenant: str = Depends(current_tenant)
    ) -> None:
        if not store.delete_integration(database, integration_id, tenant):
            raise HTTPException(status_code=404, detail="integration not found")

    @app.post("/integrations/{integration_id}/test", tags=["schedules"])
    def test_integration(
        integration_id: str, tenant: str = Depends(current_tenant)
    ) -> dict[str, Any]:
        from datetime import UTC, datetime

        from trustmesh.monitor.integrations import sample_alert

        box = _box()
        try:
            items = store.integration_configs(database, box, tenant, integration_id)
        except SecretKeyError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        if not items:
            raise HTTPException(status_code=404, detail="integration not found")
        items[0]["min_severity"] = "low"
        delivery = runner.deliver(
            database,
            sample_alert(),
            items,
            tenant=tenant,
            now=datetime.now(UTC),
            client=getattr(app.state, "integration_client", None),
            dedupe=False,
        )[0]
        return {"ok": delivery.error is None, "error": delivery.error}
