"""HTTP API for TrustMesh."""

from __future__ import annotations

from trustmesh.api.app import create_app

__all__ = ["create_app"]


def app():  # type: ignore[no-untyped-def]
    """ASGI entrypoint for `uvicorn trustmesh.api:app`."""

    return create_app()
