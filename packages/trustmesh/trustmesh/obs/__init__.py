"""Observability: structured logging and Prometheus metrics."""

from __future__ import annotations

from trustmesh.obs.logging import configure_logging, get_logger
from trustmesh.obs.metrics import (
    ANALYSES_TOTAL,
    ANALYSIS_LATENCY,
    GRAPH_EDGES,
    GRAPH_NODES,
    PATHS_FOUND,
    REGISTRY,
    render_metrics,
)

__all__ = [
    "ANALYSES_TOTAL",
    "ANALYSIS_LATENCY",
    "GRAPH_EDGES",
    "GRAPH_NODES",
    "PATHS_FOUND",
    "REGISTRY",
    "configure_logging",
    "get_logger",
    "render_metrics",
]
