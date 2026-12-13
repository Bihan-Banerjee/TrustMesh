"""HTTP API for TrustMesh.

The app needs the ``api`` extra (FastAPI). Importing this package does not, so the
CLI and helpers such as :mod:`trustmesh.api.keys` work on a base install.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from fastapi import FastAPI

__all__ = ["create_app"]


def create_app(*args: Any, **kwargs: Any) -> FastAPI:
    """Build the API application (see :func:`trustmesh.api.app.create_app`)."""

    from trustmesh.api.app import create_app as _create_app

    return _create_app(*args, **kwargs)


def app() -> FastAPI:
    """ASGI entrypoint for `uvicorn trustmesh.api:app --factory`."""

    return create_app()
