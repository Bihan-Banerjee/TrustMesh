"""The TrustMesh HTTP API.

Endpoints:

- ``POST /environments``            store an environment, return its id
- ``GET  /environments``            list this tenant's environments
- ``GET  /environments/{id}``       environment metadata
- ``POST /environments/{id}/analyze``  queue an analysis job, return a run id (202)
- ``GET  /environments/{id}/graph``   the full graphology graph
- ``GET  /environments/{id}/graph/tile``  a bounded, summarized graph view
- ``GET  /runs/{id}``               poll a run's status and findings
- ``POST /environments/{id}/remediate``  build a remediation plan (synchronous)
- ``GET  /metrics``                 Prometheus metrics
- ``GET  /healthz``                 liveness

Large analyses run off the request path via the job runner, so ``analyze``
returns immediately with a run id the client polls. The app is built by a factory
so tests can inject a synchronous runner and an isolated database.
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from trustmesh.api.security import _env_int, install_security
from trustmesh.ir.models import Environment
from trustmesh.obs.logging import configure_logging
from trustmesh.obs.metrics import render_metrics
from trustmesh.remediate import build_plan, to_json_patch
from trustmesh.remediate.model import RemediationPlan
from trustmesh.store import (
    Database,
    TenantConflict,
    create_run,
    get_run,
    list_environments,
    load_environment,
    save_environment,
    save_remediation,
)
from trustmesh.worker import InProcessJobRunner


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


def create_app(db: Database | None = None, synchronous: bool = False) -> FastAPI:
    configure_logging()
    database = db or Database()
    runner = InProcessJobRunner(database, synchronous=synchronous)

    app = FastAPI(title="TrustMesh", version="0.0.0")
    # Security middlewares are attached first (innermost); CORS is added last so
    # it is the outermost layer and can answer preflight before anything else.
    install_security(app)
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"http://(localhost|127\.0\.0\.1):\d+",
        allow_methods=["*"],
        allow_headers=["X-API-Key", "Authorization", "Content-Type"],
    )
    app.state.db = database
    app.state.runner = runner

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(content=render_metrics(), media_type="text/plain; version=0.0.4")

    @app.post("/environments", response_model=EnvironmentSummary)
    def post_environment(
        env: Environment, tenant: str = Depends(current_tenant)
    ) -> EnvironmentSummary:
        max_entities = _env_int("TRUSTMESH_MAX_ENTITIES", 500_000)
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
    ) -> dict[str, Any]:
        return {"environments": list_environments(database, tenant)}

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
        create_run(database, run_id, environment_id, tenant)
        runner.submit_analysis(run_id, environment_id)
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
        create_run(database, run_id, environment_id, tenant)
        runner.submit_job(run_id, environment_id, req.kind)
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

    @app.get("/environments/{environment_id}/report")
    def environment_report(
        environment_id: str, tenant: str = Depends(current_tenant)
    ) -> dict[str, Any]:
        from trustmesh.reporting import build_report

        env = load_environment(database, environment_id, tenant)
        if env is None:
            raise HTTPException(status_code=404, detail="environment not found")
        return build_report(env)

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
