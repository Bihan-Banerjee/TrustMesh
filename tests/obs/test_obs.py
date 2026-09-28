"""Tests for observability helpers."""

from __future__ import annotations

from trustmesh.obs import get_logger, render_metrics


def test_logger_is_usable() -> None:
    log = get_logger("test", component="unit")
    # Should not raise; structured loggers accept keyword events.
    log.info("hello", value=1)


def test_metrics_render_exposition_format() -> None:
    text = render_metrics().decode("utf-8")
    assert "trustmesh_analysis_seconds" in text
    assert "trustmesh_escalation_paths" in text
