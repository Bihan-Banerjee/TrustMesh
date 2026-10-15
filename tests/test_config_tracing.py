"""Centralized settings and the no-op-safe tracing span."""

from __future__ import annotations

import pytest

from trustmesh.config import get_settings
from trustmesh.obs.tracing import span


def test_settings_read_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TRUSTMESH_API_KEY", raising=False)
    monkeypatch.setenv("TRUSTMESH_API_KEYS", "k1:alpha,k2:beta")
    monkeypatch.setenv("TRUSTMESH_MAX_BODY_BYTES", "123")
    settings = get_settings()
    assert settings.max_body_bytes == 123
    assert settings.max_entities == 500_000  # default
    assert settings.api_key_map() == {"k1": "alpha", "k2": "beta"}


def test_single_api_key_maps_to_default_tenant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("TRUSTMESH_API_KEYS", raising=False)
    monkeypatch.setenv("TRUSTMESH_API_KEY", "solo")
    assert get_settings().api_key_map() == {"solo": "default"}


def test_tracing_span_never_raises() -> None:
    # Whether or not OpenTelemetry is installed/configured, span() is safe to use.
    with span("unit-test", attr="value"):
        pass
