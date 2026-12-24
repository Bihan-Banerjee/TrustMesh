"""The generated GCP predefined-role catalog and ``trustmesh catalog gcp-roles``."""

from __future__ import annotations

import json
import re
import sys
import types
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from trustmesh.cli.main import app
from trustmesh.gcp import catalog as gcp_catalog
from trustmesh.gcp.analyze import analyze_gcp
from trustmesh.gcp.catalog import (
    CATALOG_ENV,
    ESCALATION_PERMISSIONS,
    GcpCatalogError,
    build_catalog,
    fetch_roles,
    iter_roles,
    load_catalog,
)
from trustmesh.gcp.iam import ACT_AS, KEY_CREATE, is_custom_role, parse_gcp_export

STORAGE = {
    "name": "roles/storage.admin",
    "includedPermissions": ["storage.buckets.create", "storage.objects.get"],
}
KEYS = {
    "name": "roles/iam.securityAdmin",
    "includedPermissions": [KEY_CREATE, "iam.roles.get", ACT_AS],
}


class _Response:
    def __init__(self, payload: Any, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code

    def json(self) -> Any:
        return self._payload


class _Session:
    def __init__(self, pages: list[_Response]) -> None:
        self.pages = pages
        self.calls: list[dict[str, Any]] = []

    def get(self, url: str, params: Any, timeout: float) -> _Response:
        assert url == gcp_catalog.ROLES_URL
        self.calls.append(dict(params))
        return self.pages[min(len(self.calls), len(self.pages)) - 1]


def test_build_keeps_only_escalation_relevant_permissions() -> None:
    catalog = build_catalog([STORAGE, KEYS], source="test")
    assert catalog["version"] == 1
    assert catalog["source"] == "test"
    assert catalog["roles_scanned"] == 2
    assert catalog["roles"] == {"roles/iam.securityAdmin": sorted([ACT_AS, KEY_CREATE])}
    assert set(catalog["roles"]["roles/iam.securityAdmin"]) <= ESCALATION_PERMISSIONS


def test_iter_roles_accepts_a_response_a_list_or_saved_pages() -> None:
    assert [r["name"] for r in iter_roles({"roles": [STORAGE]})] == [STORAGE["name"]]
    assert [r["name"] for r in iter_roles([STORAGE, KEYS])] == [
        STORAGE["name"],
        KEYS["name"],
    ]
    pages = [{"roles": [STORAGE], "nextPageToken": "t"}, {"roles": [KEYS]}]
    assert len(list(iter_roles(pages))) == 2
    assert list(iter_roles({})) == []


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ("text", "expected a roles.list"),
        ({"roles": "x"}, "'roles' must be a list"),
        ([{"title": "no name"}], "string 'name'"),
        (["x"], "string 'name'"),
    ],
)
def test_iter_roles_rejects_malformed_documents(document: Any, message: str) -> None:
    with pytest.raises(GcpCatalogError, match=message):
        list(iter_roles(document))


def test_build_rejects_a_non_list_permission_field() -> None:
    with pytest.raises(GcpCatalogError, match="includedPermissions"):
        build_catalog([{"name": "roles/x", "includedPermissions": "all"}], "t")


def test_fetch_follows_pages() -> None:
    session = _Session(
        [
            _Response({"roles": [STORAGE], "nextPageToken": "page-2"}),
            _Response({"roles": [KEYS]}),
        ]
    )
    roles = fetch_roles(session)
    assert [r["name"] for r in roles] == [STORAGE["name"], KEYS["name"]]
    assert session.calls[0] == {"view": "FULL", "pageSize": 1000}
    assert session.calls[1]["pageToken"] == "page-2"


def test_fetch_reports_an_http_error() -> None:
    with pytest.raises(GcpCatalogError, match="HTTP 403"):
        fetch_roles(_Session([_Response({}, status_code=403)]))


def test_fetch_stops_after_the_page_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gcp_catalog, "MAX_PAGES", 3)
    session = _Session([_Response({"roles": [], "nextPageToken": "again"})])
    with pytest.raises(GcpCatalogError, match="3 pages"):
        fetch_roles(session)
    assert len(session.calls) == 3


def test_default_session_uses_application_default_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    def default(scopes: list[str]) -> tuple[str, str]:
        seen["scopes"] = scopes
        return "creds", "project"

    class AuthorizedSession:
        def __init__(self, credentials: str) -> None:
            seen["credentials"] = credentials

    google = types.ModuleType("google")
    auth = types.ModuleType("google.auth")
    auth.default = default  # type: ignore[attr-defined]
    transport = types.ModuleType("google.auth.transport")
    requests_mod = types.ModuleType("google.auth.transport.requests")
    requests_mod.AuthorizedSession = AuthorizedSession  # type: ignore[attr-defined]
    google.auth = auth  # type: ignore[attr-defined]
    auth.transport = transport  # type: ignore[attr-defined]
    transport.requests = requests_mod  # type: ignore[attr-defined]
    for name, module in {
        "google": google,
        "google.auth": auth,
        "google.auth.transport": transport,
        "google.auth.transport.requests": requests_mod,
    }.items():
        monkeypatch.setitem(sys.modules, name, module)

    assert isinstance(gcp_catalog.default_session(), AuthorizedSession)
    assert seen == {
        "scopes": ["https://www.googleapis.com/auth/cloud-platform.read-only"],
        "credentials": "creds",
    }


def test_load_catalog_reads_the_configured_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(CATALOG_ENV, raising=False)
    assert load_catalog() == {}
    path = tmp_path / "roles.json"
    document = build_catalog([KEYS], "t")
    document["roles"]["roles/odd"] = [KEY_CREATE, "not.relevant"]
    document["roles"]["roles/bad"] = "x"
    path.write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setenv(CATALOG_ENV, str(path))
    loaded = load_catalog()
    assert loaded["roles/iam.securityAdmin"] == frozenset({ACT_AS, KEY_CREATE})
    assert loaded["roles/odd"] == frozenset({KEY_CREATE})
    assert "roles/bad" not in loaded


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("{not json", "cannot read"),
        ('{"version": 9, "roles": {}}', "not a version 1"),
        ("[]", "not a version 1"),
        ('{"version": 1, "roles": []}', "'roles' must be an object"),
    ],
)
def test_load_catalog_rejects_bad_files(
    tmp_path: Path, content: str, message: str
) -> None:
    path = tmp_path / "roles.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(GcpCatalogError, match=message):
        load_catalog(path)


def test_load_catalog_reports_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(GcpCatalogError, match="cannot read"):
        load_catalog(tmp_path / "missing.json")


EXPORT = {
    "project_id": "p1",
    "bindings": [
        {"role": "roles/iam.securityAdmin", "members": ["user:dev@example.com"]},
        {"role": "roles/owner", "members": ["user:boss@example.com"]},
    ],
    "service_accounts": ["deploy@p1.iam.gserviceaccount.com"],
}


def test_a_catalog_role_expands_to_its_permissions() -> None:
    sa = "sa:deploy@p1.iam.gserviceaccount.com"
    without = parse_gcp_export(EXPORT, catalog={})
    assert not without.can_do("user:dev@example.com", KEY_CREATE, sa)
    catalog = {
        "roles/iam.securityAdmin": frozenset({KEY_CREATE}),
        "roles/owner": frozenset(),
        "roles/iam.serviceAccountUser": frozenset({KEY_CREATE}),
    }
    model = parse_gcp_export(EXPORT, catalog=catalog)
    assert model.can_do("user:dev@example.com", KEY_CREATE, sa)
    # The catalog never narrows a curated role or owner.
    assert model.roles["roles/owner"].grants_all
    assert model.roles["roles/iam.serviceAccountUser"].permissions == {ACT_AS, KEY_CREATE}


def test_the_catalog_finds_a_path_the_curated_subset_misses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    owner_sa = {
        "role": "roles/owner",
        "members": ["serviceAccount:deploy@p1.iam.gserviceaccount.com"],
    }
    export = {**EXPORT, "bindings": [*EXPORT["bindings"], owner_sa]}
    monkeypatch.delenv(CATALOG_ENV, raising=False)
    _, _, curated = analyze_gcp(export)
    path = tmp_path / "roles.json"
    path.write_text(json.dumps(build_catalog([KEYS], "t")), encoding="utf-8")
    monkeypatch.setenv(CATALOG_ENV, str(path))
    _, _, complete = analyze_gcp(export)

    def from_dev(result: Any) -> list[Any]:
        return [p for p in result.escalation_paths if "dev@example.com" in p.source_id]

    assert from_dev(complete) and not from_dev(curated)


def test_only_project_and_organization_roles_are_custom() -> None:
    assert is_custom_role("projects/p1/roles/deployer")
    assert is_custom_role("organizations/123/roles/auditor")
    assert not is_custom_role("roles/storage.admin")
    assert not is_custom_role("projects/p1/serviceAccounts/x")


def test_role_update_needs_a_held_custom_role() -> None:
    export = {
        "project_id": "p1",
        "role_definitions": [
            {"id": "projects/p1/roles/updater", "permissions": ["iam.roles.update"]}
        ],
        "bindings": [
            {"role": "projects/p1/roles/updater", "members": ["user:a@example.com"]},
            {"role": "roles/storage.admin", "members": ["user:a@example.com"]},
        ],
    }
    model = parse_gcp_export(export, catalog={})
    assert model.holds_custom_role("user:a@example.com")
    export["bindings"] = [
        {"role": "roles/iam.roleAdmin", "members": ["user:b@example.com"]},
        {"role": "roles/storage.admin", "members": ["user:b@example.com"]},
    ]
    # A predefined role cannot be updated, so it is no target for iam.roles.update.
    assert not parse_gcp_export(export, catalog={}).holds_custom_role(
        "user:b@example.com"
    )


runner = CliRunner()


def test_cli_builds_from_a_saved_response(tmp_path: Path) -> None:
    saved = tmp_path / "roles-list.json"
    saved.write_text(json.dumps([STORAGE, KEYS]), encoding="utf-8")
    # A long path, like a CI runner's temp dir, must not wrap the summary or
    # split the copy-paste line across lines.
    deep = tmp_path / ("d" * 70)
    deep.mkdir()
    out = deep / "catalog.json"
    result = runner.invoke(
        app, ["catalog", "gcp-roles", "--from", str(saved), "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert "1 of 2 roles" in result.output
    assert f"{CATALOG_ENV}={out}" in result.output
    assert json.loads(out.read_text(encoding="utf-8"))["roles_scanned"] == 2


def test_cli_reads_the_api_live(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    session = _Session([_Response({"roles": [KEYS]})])
    monkeypatch.setattr(gcp_catalog, "default_session", lambda: session)
    out = tmp_path / "catalog.json"
    result = runner.invoke(app, ["catalog", "gcp-roles", "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert json.loads(out.read_text(encoding="utf-8"))["source"].startswith(
        "iam.googleapis"
    )


def test_cli_explains_a_missing_google_auth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing() -> None:
        raise ImportError("No module named 'google'")

    monkeypatch.setattr(gcp_catalog, "default_session", missing)
    result = runner.invoke(app, ["catalog", "gcp-roles", "-o", str(tmp_path / "c.json")])
    assert result.exit_code == 2
    assert "pip install google-auth" in result.output


@pytest.mark.parametrize(
    ("content", "message"),
    [("{bad", "Expecting property name"), ('{"roles": 3}', "must be a list")],
)
def test_cli_reports_a_bad_saved_response(
    tmp_path: Path, content: str, message: str
) -> None:
    saved = tmp_path / "roles-list.json"
    saved.write_text(content, encoding="utf-8")
    result = runner.invoke(
        app,
        ["catalog", "gcp-roles", "--from", str(saved), "-o", str(tmp_path / "c.json")],
    )
    assert result.exit_code == 2
    # Rich wraps the error box and may color it (macOS runners force color);
    # drop the escape codes and the box border, then compare the words.
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output).replace("│", " ")
    assert message in " ".join(plain.split())
