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
    generate_latest,
)

REGISTRY = CollectorRegistry()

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


def render_metrics() -> bytes:
    """Render the current metrics in Prometheus text exposition format."""

    return generate_latest(REGISTRY)
