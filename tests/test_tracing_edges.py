"""Tracing setup and spans, against stand-in OpenTelemetry modules.

The real SDK is never configured here: a global tracer provider can only be set
once per process, so the tests install fakes and reset the module flag.
"""

from __future__ import annotations

import sys
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from trustmesh.obs import tracing


def _install(monkeypatch: pytest.MonkeyPatch, **modules: ModuleType | None) -> None:
    for name, module in modules.items():
        monkeypatch.setitem(sys.modules, name, module)


def _module(name: str, **attrs: Any) -> ModuleType:
    module = ModuleType(name)
    for key, value in attrs.items():
        setattr(module, key, value)
    return module


def test_configure_tracing_sets_one_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tracing, "_PROVIDER_SET", False)
    seen: dict[str, Any] = {}

    class Provider:
        def __init__(self, resource: Any) -> None:
            seen["resource"] = resource
            self.processors: list[Any] = []

        def add_span_processor(self, processor: Any) -> None:
            self.processors.append(processor)

    trace = _module(
        "opentelemetry.trace",
        set_tracer_provider=lambda p: seen.setdefault("provider", p),
    )
    _install(
        monkeypatch,
        opentelemetry=_module("opentelemetry", trace=trace),
        **{
            "opentelemetry.trace": trace,
            "opentelemetry.exporter.otlp.proto.http.trace_exporter": _module(
                "x", OTLPSpanExporter=lambda: "exporter"
            ),
            "opentelemetry.sdk.resources": _module(
                "r", Resource=SimpleNamespace(create=lambda attrs: attrs)
            ),
            "opentelemetry.sdk.trace": _module("t", TracerProvider=Provider),
            "opentelemetry.sdk.trace.export": _module(
                "e", BatchSpanProcessor=lambda exp: ("batch", exp)
            ),
        },
    )
    assert tracing.configure_tracing("svc") is True
    assert seen["resource"] == {"service.name": "svc"}
    assert seen["provider"].processors == [("batch", "exporter")]
    assert tracing.configure_tracing() is True  # already set: nothing new


def test_configure_tracing_without_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tracing, "_PROVIDER_SET", False)
    _install(monkeypatch, **{"opentelemetry.sdk.trace": None})
    assert tracing.configure_tracing() is False


def test_spans_carry_attributes_or_do_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    attributes: dict[str, Any] = {}

    class Current:
        def __enter__(self) -> Any:
            return SimpleNamespace(set_attribute=attributes.__setitem__)

        def __exit__(self, *exc: object) -> None:
            return None

    tracer = SimpleNamespace(start_as_current_span=lambda name: Current())
    trace = _module("opentelemetry.trace", get_tracer=lambda name: tracer)
    _install(
        monkeypatch,
        opentelemetry=_module("opentelemetry", trace=trace),
        **{"opentelemetry.trace": trace},
    )
    with tracing.span("work", env="e1"):
        pass
    assert attributes == {"env": "e1"}
    _install(monkeypatch, opentelemetry=None)
    with tracing.span("work"):
        pass
