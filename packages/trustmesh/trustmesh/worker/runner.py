"""Job execution, and the runners the API uses to get jobs executed.

A job (analyze, graph, or report) always runs the same way, through
:func:`run_job` or, in a worker, :func:`execute_job` after a claim:

1. **claim** the run (``queued`` to ``running``, attempt number incremented);
2. **compute** the result;
3. **finish** the run, but only if this attempt is still the current one.

Two runners submit jobs:

- :class:`InProcessJobRunner` (``TRUSTMESH_QUEUE_BACKEND=inprocess``, default)
  runs jobs on a thread pool inside the API process. No extra services, but jobs
  do not survive a restart and are not retried.
- :class:`RedisJobRunner` (``TRUSTMESH_QUEUE_BACKEND=redis``) puts jobs on a
  Redis stream for ``trustmesh worker`` processes, which retry transient failures,
  enforce timeouts, and recover jobs from crashed workers
  (see :mod:`trustmesh.worker.service`).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Protocol

from sqlalchemy.exc import InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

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
from trustmesh.store import (
    Database,
    claim_run,
    finish_run,
    get_run,
    load_environment,
)

if TYPE_CHECKING:
    from trustmesh.config import Settings
    from trustmesh.worker.queue import QueueStats, RedisJobQueue

log = get_logger("trustmesh.worker")


JOB_KINDS = frozenset({"analyze", "graph", "report"})

# Errors that say "try again later" rather than "this job is broken": the
# database was unreachable or its connection pool was exhausted.
TRANSIENT_ERRORS: tuple[type[BaseException], ...] = (
    OperationalError,
    InterfaceError,
    PoolTimeoutError,
)


class JobOutcome(StrEnum):
    COMPLETED = "completed"
    FAILED = "failed"
    RETRY = "retry"  # transient failure; the run is still ``running``
    TIMED_OUT = "timed_out"
    SKIPPED = "skipped"  # duplicate delivery or a superseded attempt


@dataclass(frozen=True)
class JobResult:
    outcome: JobOutcome
    error: str | None = None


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


def compute_job(kind: str, env: object) -> dict[str, Any]:
    """The result payload of one job kind for an environment."""

    if kind == "graph":
        return _run_graph(env)
    if kind == "report":
        return _run_report(env)
    return _run_analyze(env)


def execute_job(
    db: Database, run_id: str, environment_id: str, kind: str, attempt: int
) -> JobResult:
    """Compute a claimed run and record its outcome for ``attempt``.

    Transient errors are not recorded: the result is :attr:`JobOutcome.RETRY` and
    the caller decides whether to retry or give up. Any other error fails the run.
    """

    if kind not in JOB_KINDS:
        error = f"unknown job kind: {kind}"
        finish_run(db, run_id, attempt, "failed", error=error)
        return JobResult(JobOutcome.FAILED, error)

    from trustmesh.obs.tracing import span

    try:
        env = load_environment(db, environment_id)
        if env is None:
            raise LookupError(f"environment not found: {environment_id}")
        with span("trustmesh.job", kind=kind, environment_id=environment_id):
            result = compute_job(kind, env)
    except TRANSIENT_ERRORS as exc:
        error = f"{type(exc).__name__}: {exc}"
        log.warning("job_transient_error", run_id=run_id, kind=kind, error=error)
        return JobResult(JobOutcome.RETRY, error)
    except Exception as exc:
        if kind == "analyze":
            ANALYSES_TOTAL.labels(outcome="error").inc()
        error = str(exc) or type(exc).__name__
        recorded = finish_run(db, run_id, attempt, "failed", error=error)
        log.error("job_failed", run_id=run_id, kind=kind, attempt=attempt, error=error)
        return JobResult(JobOutcome.FAILED if recorded else JobOutcome.SKIPPED, error)

    if kind == "analyze":
        ANALYSES_TOTAL.labels(outcome="success").inc()
    if not finish_run(db, run_id, attempt, "completed", findings=result):
        log.warning("job_result_discarded", run_id=run_id, kind=kind, attempt=attempt)
        return JobResult(JobOutcome.SKIPPED, "attempt superseded")
    log.info("job_completed", run_id=run_id, kind=kind, attempt=attempt)
    return JobResult(JobOutcome.COMPLETED)


def run_job(
    db: Database,
    run_id: str,
    environment_id: str,
    kind: str = "analyze",
    *,
    worker: str = "inprocess",
) -> JobResult:
    """Claim and run one job to completion (no retries), recording its status."""

    attempt = claim_run(db, run_id, worker, kind=kind)
    if attempt is None:
        log.info("job_skipped", run_id=run_id, reason="not queued")
        return JobResult(JobOutcome.SKIPPED, "not queued")
    log.info("job_started", run_id=run_id, environment_id=environment_id, kind=kind)
    result = execute_job(db, run_id, environment_id, kind, attempt)
    if result.outcome is JobOutcome.RETRY:
        # The in-process runner has nowhere to retry from: record the failure.
        finish_run(db, run_id, attempt, "failed", error=result.error)
        return JobResult(JobOutcome.FAILED, result.error)
    return result


def run_analysis(db: Database, run_id: str, environment_id: str) -> None:
    """Run one analysis job (kept for backward compatibility)."""

    run_job(db, run_id, environment_id, "analyze")


class JobRunner(Protocol):
    """What the API needs from a runner."""

    def submit_job(self, run_id: str, environment_id: str, kind: str) -> None: ...

    def submit_analysis(self, run_id: str, environment_id: str) -> None: ...

    def problems(self) -> list[str]: ...

    def queue_stats(self) -> QueueStats | None: ...

    def shutdown(self) -> None: ...


def _run_job_logged(db: Database, run_id: str, environment_id: str, kind: str) -> None:
    try:
        run_job(db, run_id, environment_id, kind)
    except Exception as exc:  # a thread pool would otherwise swallow it silently
        log.error("job_crashed", run_id=run_id, kind=kind, error=str(exc))


class InProcessJobRunner:
    """Runs jobs on a background thread pool inside the API process."""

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
            self._pool.submit(_run_job_logged, self._db, run_id, environment_id, kind)

    def problems(self) -> list[str]:
        return []

    def queue_stats(self) -> QueueStats | None:
        return None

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


class RedisJobRunner:
    """Queues jobs on Redis for ``trustmesh worker`` processes to execute."""

    def __init__(self, queue: RedisJobQueue) -> None:
        self.queue = queue

    def submit_analysis(self, run_id: str, environment_id: str) -> None:
        self.submit_job(run_id, environment_id, "analyze")

    def submit_job(self, run_id: str, environment_id: str, kind: str) -> None:
        self.queue.enqueue(run_id, environment_id, kind)

    def problems(self) -> list[str]:
        try:
            self.queue.ping()
        except Exception as exc:
            return [f"job queue unreachable: {type(exc).__name__}"]
        return []

    def queue_stats(self) -> QueueStats | None:
        return self.queue.stats()

    def shutdown(self) -> None:
        self.queue.close()


def build_runner(
    settings: Settings, db: Database, synchronous: bool = False
) -> JobRunner:
    """The runner the settings ask for (``synchronous`` forces in-process, for tests)."""

    if settings.queue_backend == "redis" and not synchronous:
        from trustmesh.worker.queue import RedisJobQueue

        assert settings.redis_url is not None  # enforced by Settings validation
        return RedisJobRunner(
            RedisJobQueue.from_url(settings.redis_url, settings.queue_prefix)
        )
    return InProcessJobRunner(db, synchronous=synchronous)
