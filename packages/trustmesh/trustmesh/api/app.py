"""The TrustMesh HTTP API.

Endpoints:

- ``POST /environments``            store an environment, return its id
- ``GET  /environments``            list this tenant's environments
- ``GET  /environments/{id}``       environment metadata
- ``POST /environments/{id}/analyze``  queue an analysis job, return a run id (202)
- ``POST /environments/{id}/jobs``     queue an analyze, graph, or report job (202)
- ``GET  /environments/{id}/graph``   the full graphology graph
- ``GET  /environments/{id}/graph/tile``  a bounded, summarized graph view
- ``GET  /environments/{id}/report``  the frontend report payload
- ``GET  /environments/{id}/query/reach?target=|source=``  reachability query
- ``GET  /runs/{id}``               poll a run's status and findings
- ``POST /environments/{id}/remediate``  build a remediation plan (synchronous)
- ``POST /clouds/{azure|gcp|k8s}/report``    analyze an uploaded cloud export
- ``POST /federate/report``          analyze several exports as one cross-cloud graph
- ``GET  /timelines/{scenario}``    the attack-surface timeline of a scenario
- ``GET  /environments/{id}/compliance``  findings mapped to CIS AWS / NIST controls
- ``GET  /environments/{id}/export``  ocsf|asff|csv|md|html|junit|splunk|sarif
- ``GET|POST /schedules``, ``/schedules/{id}``, ``POST /schedules/{id}/run``  scans
- ``GET|POST /integrations``, ``POST /integrations/{id}/test``  alert destinations
- ``GET  /audit``                   this tenant's audit trail (newest first)
- ``GET  /metrics``                 Prometheus metrics
- ``GET  /healthz`` ``/readyz`` ``/version``  liveness, readiness, build info

Authentication, rate limiting, and body limits: see :mod:`trustmesh.api.security`.

Large analyses run off the request path via the job runner, so ``analyze``
returns immediately with a run id the client polls. With
``TRUSTMESH_QUEUE_BACKEND=redis`` the jobs go to a Redis queue served by
``trustmesh worker`` processes (see :mod:`trustmesh.worker.service`). The app is
built by a factory so tests can inject a runner and an isolated database.
"""

from __future__ import annotations

import contextlib
import uuid
from collections.abc import AsyncIterator, Mapping
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from trustmesh.api.middleware import ObservabilityMiddleware, SecurityHeadersMiddleware
from trustmesh.api.ratelimit import RateLimiter
from trustmesh.api.security import install_security
from trustmesh.api.ui import install_ui
from trustmesh.config import get_settings
from trustmesh.ir.models import Environment
from trustmesh.obs.logging import configure_logging, get_logger
from trustmesh.obs.metrics import BUILD_INFO, JOB_QUEUE, RUNS_REAPED, render_metrics
from trustmesh.remediate import build_plan, to_json_patch
from trustmesh.remediate.model import RemediationPlan
from trustmesh.store import (
    Database,
    TenantConflict,
    create_run,
    finish_run,
    get_run,
    list_audit_events,
    list_environments,
    load_environment,
    reap_stale_runs,
    save_environment,
    save_remediation,
)
from trustmesh.store.runs import claim_run
from trustmesh.worker import JobRunner, build_runner

log = get_logger("trustmesh.api")


def current_tenant(request: Request) -> str:
    """The tenant for this request, set by the auth middleware (default otherwise)."""

    return getattr(request.state, "tenant", "default")


class AnalyzeResponse(BaseModel):
    run_id: str
    status: str


class JobRequest(BaseModel):
    kind: Literal["analyze", "graph", "report"] = "analyze"


class JobResponse(BaseModel):
    run_id: str
    status: str
    kind: str


class EnvironmentSummary(BaseModel):
    environment_id: str
    name: str
    identities: int
    resources: int


def create_app(
    db: Database | None = None,
    synchronous: bool = False,
    dev: bool = False,
    runner: JobRunner | None = None,
    ui: bool | None = None,
) -> FastAPI:
    """Build the API.

    ``dev`` is local development mode (``trustmesh serve --dev``): it runs without
    API keys, which ``TRUSTMESH_REQUIRE_AUTH`` (the default) otherwise refuses.
    ``runner`` overrides the job runner chosen from settings (for tests).
    ``ui`` serves the bundled web console at ``/ui/`` (default: ``TRUSTMESH_UI``);
    it raises ``UIBundleMissingError`` when the installation has no console.
    """

    settings = get_settings()
    configure_logging(settings.log_level)
    database = db or Database(url=settings.database_url)
    job_runner = runner or build_runner(settings, database, synchronous=synchronous)

    _init_tracing(settings)
    _version = _package_version()
    BUILD_INFO.info(
        {
            "version": _version,
            "service": settings.service_name,
            "matcher_backend": _matcher_backend(),
        }
    )

    limiter_box: list[RateLimiter] = []

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        _reap_on_startup()
        yield
        job_runner.shutdown()
        for limiter in limiter_box:
            await limiter.close()

    app = FastAPI(
        title="TrustMesh",
        version=_version,
        description="Graph-based cloud IAM privilege-escalation analyzer.",
        lifespan=lifespan,
    )
    # Innermost-first: security (auth + rate limit, then body size), then
    # observability (request id, metrics, audit) and security headers, then CORS
    # outermost so it can answer preflight before anything else.
    limiter_box.append(install_security(app, settings, dev=dev))
    app.add_middleware(ObservabilityMiddleware, audit=settings.audit_enabled)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=settings.cors_origin_regex,
        allow_methods=["*"],
        allow_headers=["X-API-Key", "Authorization", "Content-Type"],
        expose_headers=["X-Request-ID"],
    )
    app.state.db = database
    app.state.runner = job_runner

    def _reap_on_startup() -> None:
        # Runs left queued or running by a crashed process would otherwise be
        # polled forever; fail the ones with no progress for run_stale_after.
        try:
            reaped = reap_stale_runs(database, settings.run_stale_after)
        except Exception as exc:  # a reaping failure must not stop the API
            log.warning("run_reap_failed", error=str(exc))
            return
        if reaped:
            RUNS_REAPED.inc(len(reaped))
            log.warning("runs_reaped", count=len(reaped), run_ids=reaped[:20])

    def _submit(run_id: str, environment_id: str, kind: str) -> None:
        """Hand a created run to the runner; if that fails, fail the run and say so."""

        try:
            job_runner.submit_job(run_id, environment_id, kind)
        except Exception as exc:
            log.error("job_submit_failed", run_id=run_id, error=str(exc))
            attempt = claim_run(database, run_id, "api", kind=kind)
            if attempt is not None:
                finish_run(
                    database,
                    run_id,
                    attempt,
                    "failed",
                    error=f"could not queue the job: {type(exc).__name__}",
                )
            raise HTTPException(
                status_code=503,
                detail="the job queue is unavailable; retry later",
                headers={"Retry-After": "30"},
            ) from None

    _install_error_handlers(app)
    if settings.ui if ui is None else ui:
        install_ui(app)

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", tags=["ops"])
    def readyz() -> Response:
        from sqlalchemy import text

        try:
            with database.session() as session:
                session.execute(text("SELECT 1"))
        except Exception as exc:  # database unreachable: not ready
            # The probe is unauthenticated: name the failure, keep its text (hosts,
            # SQL, driver messages) in the server log.
            log.warning("readiness_database_error", error=str(exc))
            return JSONResponse(
                {
                    "status": "not ready",
                    "detail": f"database unreachable: {type(exc).__name__}",
                },
                status_code=503,
            )
        problems = job_runner.problems()
        if problems:
            return JSONResponse(
                {"status": "not ready", "detail": "; ".join(problems)}, status_code=503
            )
        return JSONResponse({"status": "ready", "queue": settings.queue_backend})

    @app.get("/version", tags=["ops"])
    def version() -> dict[str, str]:
        return {
            "version": _version,
            "service": settings.service_name,
            "matcher_backend": _matcher_backend(),
        }

    @app.get("/metrics")
    def metrics() -> Response:
        try:
            stats = job_runner.queue_stats()
        except Exception as exc:  # the queue being down must not break scraping
            log.warning("queue_stats_failed", error=str(exc))
            stats = None
        if stats is not None:
            JOB_QUEUE.labels(state="waiting").set(stats.waiting)
            JOB_QUEUE.labels(state="in_flight").set(stats.in_flight)
            JOB_QUEUE.labels(state="delayed").set(stats.delayed)
            JOB_QUEUE.labels(state="dead").set(stats.dead)
        return Response(content=render_metrics(), media_type="text/plain; version=0.0.4")

    @app.post("/environments", response_model=EnvironmentSummary)
    def post_environment(
        env: Environment, tenant: str = Depends(current_tenant)
    ) -> EnvironmentSummary:
        max_entities = settings.max_entities
        if len(env.identities) + len(env.resources) > max_entities:
            raise HTTPException(
                status_code=413,
                detail=f"environment exceeds the {max_entities} identity+resource limit",
            )
        try:
            save_environment(database, env, tenant)
        except TenantConflict:
            raise HTTPException(
                status_code=409, detail="environment id belongs to another tenant"
            ) from None
        return EnvironmentSummary(
            environment_id=env.environment_id,
            name=env.name,
            identities=len(env.identities),
            resources=len(env.resources),
        )

    @app.get("/environments")
    def list_environments_endpoint(
        tenant: str = Depends(current_tenant),
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit = max(1, min(limit, 500))
        offset = max(0, offset)
        rows = list_environments(database, tenant)
        page = rows[offset : offset + limit]
        return {
            "environments": page,
            "total": len(rows),
            "limit": limit,
            "offset": offset,
        }

    @app.get("/environments/{environment_id}", response_model=EnvironmentSummary)
    def get_environment(
        environment_id: str, tenant: str = Depends(current_tenant)
    ) -> EnvironmentSummary:
        env = load_environment(database, environment_id, tenant)
        if env is None:
            raise HTTPException(status_code=404, detail="environment not found")
        return EnvironmentSummary(
            environment_id=env.environment_id,
            name=env.name,
            identities=len(env.identities),
            resources=len(env.resources),
        )

    @app.post(
        "/environments/{environment_id}/analyze",
        response_model=AnalyzeResponse,
        status_code=status.HTTP_202_ACCEPTED,
    )
    def analyze_environment(
        environment_id: str, tenant: str = Depends(current_tenant)
    ) -> AnalyzeResponse:
        if load_environment(database, environment_id, tenant) is None:
            raise HTTPException(status_code=404, detail="environment not found")
        run_id = uuid.uuid4().hex
        create_run(database, run_id, environment_id, tenant, kind="analyze")
        _submit(run_id, environment_id, "analyze")
        return AnalyzeResponse(run_id=run_id, status="queued")

    @app.post(
        "/environments/{environment_id}/jobs",
        response_model=JobResponse,
        status_code=status.HTTP_202_ACCEPTED,
    )
    def submit_job(
        environment_id: str,
        req: JobRequest,
        tenant: str = Depends(current_tenant),
    ) -> JobResponse:
        """Queue an analyze, graph, or report build off the request path.

        For very large environments, use this instead of the synchronous
        ``/graph`` and ``/report`` endpoints: it returns a run id to poll via
        ``GET /runs/{id}``, whose ``findings`` field holds the finished result.
        """

        if load_environment(database, environment_id, tenant) is None:
            raise HTTPException(status_code=404, detail="environment not found")
        run_id = uuid.uuid4().hex
        create_run(database, run_id, environment_id, tenant, kind=req.kind)
        _submit(run_id, environment_id, req.kind)
        return JobResponse(run_id=run_id, status="queued", kind=req.kind)

    @app.get("/environments/{environment_id}/graph")
    def environment_graph(
        environment_id: str, tenant: str = Depends(current_tenant)
    ) -> dict[str, Any]:
        from trustmesh.graph import build_graph, to_graphology

        env = load_environment(database, environment_id, tenant)
        if env is None:
            raise HTTPException(status_code=404, detail="environment not found")
        return to_graphology(build_graph(env))

    @app.get("/environments/{environment_id}/graph/tile")
    def environment_graph_tile(
        environment_id: str,
        focus: str | None = None,
        radius: int = 1,
        limit: int = 400,
        tenant: str = Depends(current_tenant),
    ) -> dict[str, Any]:
        from trustmesh.graph import build_graph, to_graphology
        from trustmesh.graph.tiling import escalation_priority_nodes, tile_graph
        from trustmesh.reach.analyzer import analyze_graph

        env = load_environment(database, environment_id, tenant)
        if env is None:
            raise HTTPException(status_code=404, detail="environment not found")

        radius = max(1, min(radius, 4))
        limit = max(10, min(limit, 5000))
        graph = build_graph(env)
        graphology = to_graphology(graph)
        priority = escalation_priority_nodes(analyze_graph(env, graph))
        return tile_graph(
            graphology, focus=focus, radius=radius, limit=limit, priority=priority
        )

    @app.get("/environments/{environment_id}/query/reach")
    def environment_reach_query(
        environment_id: str,
        target: str | None = None,
        source: str | None = None,
        tenant: str = Depends(current_tenant),
    ) -> dict[str, Any]:
        """Who can reach ``target``, or what ``source`` can reach (give exactly one).

        Either takes a full ARN or a name that matches exactly one node.
        """

        from trustmesh.graph import build_graph
        from trustmesh.reach.analyzer import admin_ids
        from trustmesh.reach.query import (
            Direction,
            UnknownNode,
            reach_to_dict,
            resolve_node,
            run_query,
        )

        if (target is None) == (source is None):
            raise HTTPException(
                status_code=400, detail="pass exactly one of target or source"
            )
        env = load_environment(database, environment_id, tenant)
        if env is None:
            raise HTTPException(status_code=404, detail="environment not found")
        graph = build_graph(env)
        admins = admin_ids(env)
        try:
            node = resolve_node(graph, target or source or "")
        except UnknownNode as exc:
            raise HTTPException(status_code=404, detail=str(exc.args[0])) from None
        direction: Direction = "who-can-reach" if target is not None else "what-can"
        return reach_to_dict(
            run_query(graph, direction, node, lambda n: n in admins), graph
        )

    @app.get("/environments/{environment_id}/report")
    def environment_report(
        environment_id: str, tenant: str = Depends(current_tenant)
    ) -> dict[str, Any]:
        from trustmesh.reporting import build_report

        env = load_environment(database, environment_id, tenant)
        if env is None:
            raise HTTPException(status_code=404, detail="environment not found")
        return build_report(env)

    @app.get("/environments/{environment_id}/compliance")
    def environment_compliance(
        environment_id: str,
        framework: str = "nist-800-53-r5",
        tenant: str = Depends(current_tenant),
    ) -> dict[str, Any]:
        """Findings related to each control of ``framework`` (or ``all``)."""

        from trustmesh.compliance import FRAMEWORKS, ComplianceError, assess
        from trustmesh.reporting import build_report

        env = load_environment(database, environment_id, tenant)
        if env is None:
            raise HTTPException(status_code=404, detail="environment not found")
        report = build_report(env)
        if framework == "all":
            return {"frameworks": [assess(report, f) for f in FRAMEWORKS]}
        try:
            return assess(report, framework)
        except ComplianceError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/environments/{environment_id}/export")
    def environment_export(
        environment_id: str,
        format: str,
        account_id: str | None = None,
        region: str = "us-east-1",
        fail_on: str = "high",
        tenant: str = Depends(current_tenant),
    ) -> Response:
        """The environment's findings as ocsf|asff|csv|md|html|junit|splunk|sarif."""

        from trustmesh.formats.asff import AsffError
        from trustmesh.formats.export import FORMATS, render
        from trustmesh.reporting import build_report

        spec = FORMATS.get(format)
        if spec is None:
            raise HTTPException(
                status_code=422, detail=f"unknown format ({'|'.join(FORMATS)})"
            )
        env = load_environment(database, environment_id, tenant)
        if env is None:
            raise HTTPException(status_code=404, detail="environment not found")
        try:
            body = render(
                build_report(env),
                format,
                account_id=account_id,
                region=region,
                fail_on=fail_on,
            )
        except (AsffError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        import re

        safe = re.sub(r"[^A-Za-z0-9._-]", "_", environment_id)[:100]
        filename = f"trustmesh-{safe}.{spec.extension}"
        return Response(
            content=body,
            media_type=spec.media_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.post("/clouds/{cloud}/report")
    def cloud_report(cloud: str, export: dict[str, Any]) -> dict[str, Any]:
        """Analyze an Azure, GCP or Kubernetes export and return a report-shaped payload."""

        from trustmesh.cloud import CLOUDS, build_cloud_report

        if cloud not in CLOUDS:
            raise HTTPException(
                status_code=404, detail=f"unsupported cloud: {cloud} (azure|gcp|k8s)"
            )
        return build_cloud_report(cloud, export)

    @app.post("/federate/report")
    def federated_report(body: dict[str, Any]) -> dict[str, Any]:
        """Analyze several exports (``{"exports": [...]}``) as one federated graph."""

        from trustmesh.federate import build_federated_report

        exports = body.get("exports")
        if not isinstance(exports, list) or not exports:
            raise HTTPException(status_code=422, detail="body must be {'exports': [...]}")
        try:
            return build_federated_report(exports)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    from trustmesh.api.schedules import register as register_schedules

    register_schedules(app, database, current_tenant)

    @app.get("/timelines/{scenario}")
    def scenario_timeline(scenario: str) -> dict[str, Any]:
        from trustmesh.snapshots import HISTORIES, build_timeline

        builder = HISTORIES.get(scenario)
        if builder is None:
            raise HTTPException(status_code=404, detail="no history for scenario")
        points = build_timeline(builder())
        return {
            "scenario": scenario,
            "points": [
                {
                    "captured_at": p.captured_at,
                    "escalation_paths": p.escalation_paths,
                    "severity_counts": p.severity_counts,
                    "findings": p.findings,
                    "graph": p.graph,
                    "added": p.added,
                    "removed": p.removed,
                }
                for p in points
            ],
        }

    @app.get("/audit", tags=["ops"])
    def audit_events(
        limit: int = 100, offset: int = 0, tenant: str = Depends(current_tenant)
    ) -> dict[str, Any]:
        """The caller's audit trail, newest first (tenant scoped, paginated)."""

        limit = max(1, min(limit, 500))
        offset = max(0, offset)
        events, total = list_audit_events(database, tenant, limit=limit, offset=offset)
        return {"events": events, "total": total, "limit": limit, "offset": offset}

    @app.get("/runs/{run_id}")
    def read_run(run_id: str, tenant: str = Depends(current_tenant)) -> dict[str, Any]:
        run = get_run(database, run_id, tenant)
        if run is None:
            raise HTTPException(status_code=404, detail="run not found")
        return run

    @app.post("/environments/{environment_id}/remediate")
    def remediate_environment(
        environment_id: str, tenant: str = Depends(current_tenant)
    ) -> dict[str, Any]:
        env = load_environment(database, environment_id, tenant)
        if env is None:
            raise HTTPException(status_code=404, detail="environment not found")
        plan = build_plan(env)
        payload = _plan_to_dict(plan)
        rem_id = uuid.uuid4().hex
        save_remediation(database, rem_id, environment_id, payload)
        payload["remediation_id"] = rem_id
        return payload

    return app


def _plan_to_dict(plan: RemediationPlan) -> dict[str, Any]:
    return {
        "environment_id": plan.environment_id,
        "initial_paths": plan.initial_paths,
        "final_paths": plan.final_paths,
        "reduction_pct": plan.reduction_pct,
        "edits": to_json_patch([step.edit for step in plan.steps]),
        "steps": [
            {
                "edit": step.edit.describe(),
                "rationale": step.rationale,
                "paths_after": step.result.paths_after,
                "paths_eliminated": step.result.paths_eliminated,
            }
            for step in plan.steps
        ],
    }


def _package_version() -> str:
    """``trustmesh.__version__``, the single source of truth.

    Installed distribution metadata is deliberately not consulted: in an editable
    install it is frozen at install time and goes stale after a version bump.
    """

    from trustmesh import __version__

    return __version__


def _matcher_backend() -> str:
    from trustmesh.policy.matching import backend_name

    return backend_name()


def _init_tracing(settings: Any) -> None:
    """Configure OpenTelemetry tracing when enabled and installed (else a no-op)."""

    if not settings.otel_enabled:
        return
    try:
        from trustmesh.obs.tracing import configure_tracing

        configure_tracing(settings.service_name)
    except ImportError:  # the 'otel' extra is not installed
        pass


def _problem(
    status_code: int,
    title: str,
    detail: str,
    request: Request,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    """An RFC 7807 problem+json response, carrying the request id."""

    body: dict[str, Any] = {
        "type": "about:blank",
        "title": title,
        "status": status_code,
        "detail": detail,
    }
    request_id = getattr(request.state, "request_id", None)
    if request_id:
        body["request_id"] = request_id
    return JSONResponse(
        body,
        status_code=status_code,
        headers=headers,
        media_type="application/problem+json",
    )


def _install_error_handlers(app: FastAPI) -> None:
    # Registered on Starlette's base class so it also covers routing errors (404,
    # 405) and edge errors raised below FastAPI, such as a streamed body over the
    # size limit, not just FastAPI's own HTTPException subclass.
    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return _problem(
            exc.status_code, "request failed", str(exc.detail), request, exc.headers
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return _problem(422, "validation error", str(exc.errors()), request)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        import structlog

        structlog.get_logger("trustmesh.http").error(
            "unhandled_error", error=str(exc), error_type=type(exc).__name__
        )
        return _problem(
            500, "internal server error", "an unexpected error occurred", request
        )
