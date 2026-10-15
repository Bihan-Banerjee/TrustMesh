"""Optional OpenTelemetry tracing.

Tracing is off by default and degrades to a no-op when the ``otel`` extra is not
installed or ``TRUSTMESH_OTEL_ENABLED`` is unset, so the rest of the code can wrap
work in ``span(...)`` unconditionally. When enabled it exports OTLP over HTTP using
the standard ``OTEL_EXPORTER_OTLP_ENDPOINT`` environment variable.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterator
from typing import Any

_PROVIDER_SET = False


def configure_tracing(service_name: str = "trustmesh") -> bool:
    """Set up an OTLP tracer provider. Returns True if tracing was configured."""

    global _PROVIDER_SET
    if _PROVIDER_SET:
        return True
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import (
            OTLPSpanExporter,
        )
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
    except ImportError:
        return False

    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)
    _PROVIDER_SET = True
    return True


@contextlib.contextmanager
def span(name: str, **attributes: Any) -> Iterator[None]:
    """Start a span if tracing is active; otherwise do nothing."""

    try:
        from opentelemetry import trace
    except ImportError:
        yield
        return

    tracer = trace.get_tracer("trustmesh")
    with tracer.start_as_current_span(name) as current:
        for key, value in attributes.items():
            current.set_attribute(key, value)
        yield
