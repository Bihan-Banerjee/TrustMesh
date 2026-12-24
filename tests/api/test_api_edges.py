"""API paths the main tests do not reach: startup, readiness, 404s and errors."""

from __future__ import annotations

import importlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from trustmesh.api import create_app
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import Database, claim_run, get_run, save_environment

# trustmesh.api re-exports a function named `app`, which hides the module.
app_module = importlib.import_module("trustmesh.api.app")


def _db(tmp_path: Path) -> Database:
    database = Database(url=f"sqlite:///{tmp_path / 'edges.db'}")
    save_environment(database, build_starter_org())
    return database


def test_a_failed_reap_does_not_stop_startup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: Any) -> list[str]:
        raise RuntimeError("database locked")

    monkeypatch.setattr(app_module, "reap_stale_runs", broken)
    with TestClient(create_app(db=_db(tmp_path), synchronous=True)) as client:
        assert client.get("/healthz").status_code == 200


def test_readiness_names_the_failure_without_its_details(tmp_path: Path) -> None:
    database = _db(tmp_path)
    client = TestClient(create_app(db=database, synchronous=True))

    class Down:
        def __enter__(self) -> Any:
            raise ConnectionError(
                "could not connect to db.internal.example:5432 as admin"
            )

        def __exit__(self, *exc: object) -> None:
            return None

    database.session = lambda: Down()  # type: ignore[method-assign]
    response = client.get("/readyz")
    assert response.status_code == 503
    assert response.json()["detail"] == "database unreachable: ConnectionError"
    assert "db.internal" not in response.text


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("post", "/environments/ghost/jobs", {"kind": "graph"}),
        ("get", "/environments/ghost/graph", None),
        ("get", "/environments/ghost/graph/tile", None),
        ("get", "/environments/ghost/report", None),
        ("post", "/environments/ghost/remediate", None),
    ],
)
def test_unknown_environments_are_404(
    tmp_path: Path, method: str, path: str, body: Any
) -> None:
    client = TestClient(create_app(db=_db(tmp_path), synchronous=True))
    response = client.request(method, path, json=body)
    assert response.status_code == 404
    assert response.json()["detail"] == "environment not found"


def test_a_submit_failure_on_a_run_another_process_took(tmp_path: Path) -> None:
    database = _db(tmp_path)

    class Racing:
        def submit_job(self, run_id: str, environment_id: str, kind: str) -> None:
            claim_run(database, run_id, "elsewhere", kind=kind)  # someone else won
            raise ConnectionError("queue down")

        def problems(self) -> list[str]:
            return []

        def queue_stats(self) -> None:
            return None

        def shutdown(self) -> None:
            return None

    client = TestClient(create_app(db=database, runner=Racing()))  # type: ignore[arg-type]
    response = client.post("/environments/starter-org/jobs", json={"kind": "graph"})
    assert response.status_code == 503
    run_id = next(iter(_run_ids(database)))
    run = get_run(database, run_id)
    assert run is not None and run["status"] == "running"  # left to its new owner


def _run_ids(database: Database) -> list[str]:
    from sqlalchemy import select

    from trustmesh.store.db import RunRow

    with database.session() as session:
        return list(session.scalars(select(RunRow.id)))


def test_tracing_is_configured_only_when_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    from trustmesh.obs import tracing

    seen: list[str] = []
    monkeypatch.setattr(tracing, "configure_tracing", lambda name: seen.append(name))
    app_module._init_tracing(SimpleNamespace(otel_enabled=False, service_name="svc"))
    app_module._init_tracing(SimpleNamespace(otel_enabled=True, service_name="svc"))
    assert seen == ["svc"]

    def missing(name: str) -> None:
        raise ImportError("no opentelemetry")

    monkeypatch.setattr(tracing, "configure_tracing", missing)
    app_module._init_tracing(SimpleNamespace(otel_enabled=True, service_name="svc"))


def test_problems_without_a_request_id_and_unexpected_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    bare = SimpleNamespace(state=SimpleNamespace())
    body = json.loads(app_module._problem(400, "t", "d", bare).body)  # type: ignore[arg-type]
    assert "request_id" not in body

    import trustmesh.reporting as reporting

    def explode(env: Any) -> dict[str, Any]:
        raise RuntimeError("secret internals")

    monkeypatch.setattr(reporting, "build_report", explode)
    client = TestClient(
        create_app(db=_db(tmp_path), synchronous=True), raise_server_exceptions=False
    )
    response = client.get("/environments/starter-org/report")
    assert response.status_code == 500
    assert response.json()["detail"] == "an unexpected error occurred"
    assert "secret internals" not in response.text


def test_startup_with_nothing_to_reap(tmp_path: Path) -> None:
    with TestClient(create_app(db=_db(tmp_path), synchronous=True)) as client:
        assert client.get("/healthz").status_code == 200
