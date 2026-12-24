"""Centralized settings and the no-op-safe tracing span."""

from __future__ import annotations

import pytest

from trustmesh.config import get_settings
from trustmesh.obs.tracing import span


def test_settings_read_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTMESH_API_KEYS", "sha256:" + "a" * 64 + ":alpha")
    monkeypatch.setenv("TRUSTMESH_MAX_BODY_BYTES", "123")
    monkeypatch.delenv("TRUSTMESH_REQUIRE_AUTH")
    settings = get_settings()
    assert settings.max_body_bytes == 123
    assert settings.max_entities == 500_000  # default
    assert settings.api_keys.endswith(":alpha")
    assert settings.require_auth is True  # the 2.0 default


def test_tracing_span_never_raises() -> None:
    # Whether or not OpenTelemetry is installed/configured, span() is safe to use.
    with span("unit-test", attr="value"):
        pass
