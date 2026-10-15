"""HTTP API for TrustMesh."""

from __future__ import annotations

from typing import TYPE_CHECKING

from trustmesh.api.app import create_app

if TYPE_CHECKING:
    from fastapi import FastAPI

__all__ = ["create_app"]


def app() -> FastAPI:
    """ASGI entrypoint for `uvicorn trustmesh.api:app --factory`."""

    return create_app()
