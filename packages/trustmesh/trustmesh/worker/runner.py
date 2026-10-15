"""Async job execution for analyses that should not block the request path.

The default :class:`InProcessJobRunner` runs jobs on a thread pool and records
their status in the database, which is enough to demonstrate the async design and
keeps local development and tests free of external services. In production the
same ``submit_analysis`` contract is backed by an arq worker on Redis; the API
does not care which runner it holds.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any

from trustmesh.graph.builder import build_graph
from trustmesh.obs.logging import get_logger
from trustmesh.obs.metrics import (
    ANALYSES_TOTAL,
    ANALYSIS_LATENCY,
    GRAPH_EDGES,
    GRAPH_NODES,
    PATHS_FOUND,
)
from trustmesh.reach.analyzer import admin_ids, analyze_graph
from trustmesh.reach.report import scored_findings_to_dict
from trustmesh.risk import score_paths
from trustmesh.store import Database, get_run, load_environment, set_run_status

log = get_logger("trustmesh.worker")


JOB_KINDS = frozenset({"analyze", "graph", "report"})


def _run_analyze(env: object) -> dict[str, Any]:
    from trustmesh.ir.models import Environment

    assert isinstance(env, Environment)
    with ANALYSIS_LATENCY.time():
        graph = build_graph(env)
        admins = admin_ids(env)
        result = analyze_graph(env, graph)
        scored = score_paths(graph, env, result, lambda node: node in admins)
    GRAPH_NODES.set(graph.node_count)
    GRAPH_EDGES.set(graph.edge_count)
    PATHS_FOUND.observe(len(result.escalation_paths))
    findings = scored_findings_to_dict(env.environment_id, scored)
    findings["sensitive_access_count"] = len(result.sensitive_access)
    return findings


def _run_graph(env: object) -> dict[str, Any]:
    from trustmesh.graph import build_graph as _build
    from trustmesh.graph import to_graphology
    from trustmesh.ir.models import Environment

    assert isinstance(env, Environment)
    graph = _build(env)
    GRAPH_NODES.set(graph.node_count)
    GRAPH_EDGES.set(graph.edge_count)
    return {"graph": to_graphology(graph)}


def _run_report(env: object) -> dict[str, Any]:
    from trustmesh.ir.models import Environment
    from trustmesh.reporting import build_report

    assert isinstance(env, Environment)
    return build_report(env)


def run_job(
    db: Database, run_id: str, environment_id: str, kind: str = "analyze"
) -> None:
    """Run one job (analyze, graph, or report) to completion, recording status.

    The result is stored on the run (as its ``findings`` payload) so a client can
    kick off expensive graph or report builds off the request path and poll for
    them, the same way analyses already work.
    """

    if kind not in JOB_KINDS:
        set_run_status(db, run_id, "failed", error=f"unknown job kind: {kind}")
        return

    from trustmesh.obs.tracing import span

    set_run_status(db, run_id, "running")
    log.info("job_started", run_id=run_id, environment_id=environment_id, kind=kind)
    try:
        env = load_environment(db, environment_id)
        if env is None:
            raise ValueError(f"environment not found: {environment_id}")

        with span("trustmesh.job", kind=kind, environment_id=environment_id):
            if kind == "graph":
                result = _run_graph(env)
            elif kind == "report":
                result = _run_report(env)
            else:
                result = _run_analyze(env)

        if kind == "analyze":
            ANALYSES_TOTAL.labels(outcome="success").inc()
        set_run_status(db, run_id, "completed", findings=result)
        log.info("job_completed", run_id=run_id, kind=kind)
    except Exception as exc:
        if kind == "analyze":
            ANALYSES_TOTAL.labels(outcome="error").inc()
        set_run_status(db, run_id, "failed", error=str(exc))
        log.error("job_failed", run_id=run_id, kind=kind, error=str(exc))


def run_analysis(db: Database, run_id: str, environment_id: str) -> None:
    """Run one analysis job (kept for backward compatibility)."""

    run_job(db, run_id, environment_id, "analyze")


class InProcessJobRunner:
    """Runs analysis jobs on a background thread pool."""

    def __init__(
        self, db: Database, max_workers: int = 2, synchronous: bool = False
    ) -> None:
        self._db = db
        self._synchronous = synchronous
        self._pool = ThreadPoolExecutor(max_workers=max_workers)

    def submit_analysis(self, run_id: str, environment_id: str) -> None:
        self.submit_job(run_id, environment_id, "analyze")

    def submit_job(self, run_id: str, environment_id: str, kind: str) -> None:
        if self._synchronous:
            run_job(self._db, run_id, environment_id, kind)
        else:
            self._pool.submit(run_job, self._db, run_id, environment_id, kind)

    def wait(self, run_id: str, timeout: float = 30.0) -> dict[str, Any] | None:
        """Block until a run leaves the queued/running state (for tests)."""

        import time

        deadline = time.time() + timeout
        while time.time() < deadline:
            run = get_run(self._db, run_id)
            if run is not None and run["status"] in ("completed", "failed"):
                return run
            time.sleep(0.02)
        return get_run(self._db, run_id)

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False)
