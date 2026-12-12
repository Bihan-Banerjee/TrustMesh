"""The audit trail: recorded per request, tenant scoped, never breaks requests."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from trustmesh.api import create_app
from trustmesh.api.keys import config_entry
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import Database, list_audit_events


def _client(tmp_path: Path, name: str) -> tuple[TestClient, Database]:
    db = Database(url=f"sqlite:///{tmp_path / f'{name}.db'}")
    return TestClient(create_app(db=db, synchronous=True)), db


@pytest.fixture
def keyed(monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, str], dict[str, str]]:
    monkeypatch.setenv(
        "TRUSTMESH_API_KEYS",
        f"{config_entry('ka', 'tenant-a')},{config_entry('kb', 'tenant-b')}",
    )
    return {"X-API-Key": "ka"}, {"X-API-Key": "kb"}


def test_requests_are_audited_with_tenant_key_and_environment(
    tmp_path: Path, keyed: tuple[dict[str, str], dict[str, str]]
) -> None:
    a, _ = keyed
    client, _db = _client(tmp_path, "audit")
    env = build_starter_org().model_dump(mode="json", exclude_none=True)
    client.post("/environments", json=env, headers={**a, "X-Request-ID": "req-123"})
    client.get("/environments/starter-org/report", headers=a)

    body = client.get("/audit", headers=a).json()
    routes = [event["route"] for event in body["events"]]
    assert routes[:2] == ["/environments/{environment_id}/report", "/environments"]
    report, post = body["events"][0], body["events"][1]
    assert report["environment_id"] == "starter-org"
    assert report["tenant"] == "tenant-a"
    assert report["key_id"] and len(report["key_id"]) == 12
    assert post["method"] == "POST" and post["status"] == 200
    assert post["request_id"] == "req-123"


def test_audit_is_tenant_scoped(
    tmp_path: Path, keyed: tuple[dict[str, str], dict[str, str]]
) -> None:
    a, b = keyed
    client, _db = _client(tmp_path, "scoped")
    client.get("/environments", headers=a)
    client.get("/environments", headers=a)
    b_events = client.get("/audit", headers=b).json()["events"]
    assert all(event["tenant"] == "tenant-b" for event in b_events)
    assert not any(event["route"] == "/environments" for event in b_events)


def test_failed_auth_is_audited_under_reserved_tenant(
    tmp_path: Path, keyed: tuple[dict[str, str], dict[str, str]]
) -> None:
    client, db = _client(tmp_path, "failed")
    assert client.get("/environments", headers={"X-API-Key": "wrong"}).status_code == 401
    events, total = list_audit_events(db, "_unauthenticated")
    assert total == 1
    assert events[0]["status"] == 401 and events[0]["key_id"] is None


def test_ops_endpoints_are_not_audited(tmp_path: Path) -> None:
    client, db = _client(tmp_path, "ops")
    for path in ("/healthz", "/readyz", "/metrics", "/version"):
        client.get(path)
    assert list_audit_events(db, "default")[1] == 0


def test_audit_can_be_disabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTMESH_AUDIT_ENABLED", "false")
    client, db = _client(tmp_path, "off")
    client.get("/environments")
    assert list_audit_events(db, "default")[1] == 0


def test_audit_pagination(tmp_path: Path) -> None:
    client, _db = _client(tmp_path, "page")
    for _ in range(5):
        client.get("/environments")
    page = client.get("/audit?limit=2&offset=1").json()
    assert page["limit"] == 2 and page["offset"] == 1
    assert len(page["events"]) == 2
    assert page["total"] >= 5


def test_audit_write_failure_never_fails_the_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import trustmesh.store as store

    def boom(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(store, "record_audit_event", boom)
    client, _db = _client(tmp_path, "boom")
    assert client.get("/environments").status_code == 200
