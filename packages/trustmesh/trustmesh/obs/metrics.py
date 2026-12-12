"""Prometheus metrics for the analysis pipeline.

Metrics are registered on a dedicated registry so tests can inspect them in
isolation and the API can expose them at /metrics. The key operational signals
are analysis latency, the size of the graph analyzed, and how many paths were
found per run, plus which matcher backend is active.
"""

from __future__ import annotations

from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    Info,
    generate_latest,
)

REGISTRY = CollectorRegistry()

BUILD_INFO = Info(
    "trustmesh_build",
    "Build and runtime information",
    registry=REGISTRY,
)

HTTP_REQUESTS = Counter(
    "trustmesh_http_requests_total",
    "HTTP requests, labeled by method, route template, and status class",
    ["method", "route", "status"],
    registry=REGISTRY,
)
HTTP_LATENCY = Histogram(
    "trustmesh_http_request_seconds",
    "HTTP request latency by method and route template",
    ["method", "route"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
    registry=REGISTRY,
)
HTTP_IN_FLIGHT = Gauge(
    "trustmesh_http_in_flight",
    "Number of HTTP requests currently being served",
    registry=REGISTRY,
)

ANALYSIS_LATENCY = Histogram(
    "trustmesh_analysis_seconds",
    "Wall-clock time to analyze an environment",
    buckets=(0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120),
    registry=REGISTRY,
)
GRAPH_NODES = Gauge(
    "trustmesh_graph_nodes",
    "Number of nodes in the most recently analyzed graph",
    registry=REGISTRY,
)
GRAPH_EDGES = Gauge(
    "trustmesh_graph_edges",
    "Number of edges in the most recently analyzed graph",
    registry=REGISTRY,
)
PATHS_FOUND = Histogram(
    "trustmesh_escalation_paths",
    "Escalation paths found per analysis run",
    buckets=(0, 1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000),
    registry=REGISTRY,
)
ANALYSES_TOTAL = Counter(
    "trustmesh_analyses_total",
    "Total analyses run, labeled by outcome",
    ["outcome"],
    registry=REGISTRY,
)

AUTH_FAILURES = Counter(
    "trustmesh_auth_failures_total",
    "Requests rejected for a missing or invalid API key",
    registry=REGISTRY,
)
RATE_LIMITED = Counter(
    "trustmesh_rate_limited_total",
    "Requests rejected with 429, by which limit was hit",
    ["reason"],
    registry=REGISTRY,
)
RATE_LIMIT_BACKEND_ERRORS = Counter(
    "trustmesh_rate_limit_backend_errors_total",
    "Rate-limit backend failures (the request was allowed: fail open)",
    registry=REGISTRY,
)
BODY_TOO_LARGE = Counter(
    "trustmesh_body_too_large_total",
    "Requests rejected with 413 for exceeding the body-size limit",
    registry=REGISTRY,
)
AUDIT_WRITE_ERRORS = Counter(
    "trustmesh_audit_write_errors_total",
    "Audit events that could not be persisted",
    registry=REGISTRY,
)

JOBS_TOTAL = Counter(
    "trustmesh_jobs_total",
    "Background job attempts by kind and outcome (completed, failed, retried, "
    "timed_out, dead_lettered, skipped)",
    ["kind", "outcome"],
    registry=REGISTRY,
)

JOB_DURATION = Histogram(
    "trustmesh_job_duration_seconds",
    "Wall-clock duration of one background job attempt",
    ["kind"],
    buckets=(0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600, 1800),
    registry=REGISTRY,
)

JOB_QUEUE = Gauge(
    "trustmesh_job_queue",
    "Jobs in the Redis queue by state (waiting, in_flight, delayed, dead)",
    ["state"],
    registry=REGISTRY,
)

WORKER_IN_FLIGHT = Gauge(
    "trustmesh_worker_jobs_in_flight",
    "Jobs this worker process is running",
    registry=REGISTRY,
)

QUEUE_ERRORS = Counter(
    "trustmesh_queue_errors_total",
    "Errors talking to the job queue (Redis)",
    registry=REGISTRY,
)

RUNS_REAPED = Counter(
    "trustmesh_runs_reaped_total",
    "Runs failed as abandoned after making no progress",
    registry=REGISTRY,
)


def render_metrics() -> bytes:
    """Render the current metrics in Prometheus text exposition format."""

    return generate_latest(REGISTRY)
