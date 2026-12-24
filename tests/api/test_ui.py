"""The bundled web console served by the API (``trustmesh serve --ui``)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from trustmesh.api import create_app
from trustmesh.api import ui as ui_module
from trustmesh.api.keys import hash_key
from trustmesh.api.ui import (
    API_META,
    UIBundleMissingError,
    install_ui,
    is_public_ui_path,
    ui_available,
)
from trustmesh.cli.main import app as cli_app
from trustmesh.store import Database

KEY = "ui-test-key"
INDEX = """<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <title>TrustMesh</title>
    <script type="module" crossorigin src="./assets/index-abc123.js"></script>
  </head>
  <body><div id="root"></div></body>
</html>
"""


@pytest.fixture
def console_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "ui_static"
    (directory / "assets").mkdir(parents=True)
    (directory / "index.html").write_text(INDEX, "utf-8")
    (directory / "assets" / "index-abc123.js").write_text("console.log(1)", "utf-8")
    (directory / "favicon.svg").write_text("<svg/>", "utf-8")
    (directory / "sample.json").write_text("{}", "utf-8")
    monkeypatch.setattr(ui_module, "UI_DIR", directory)
    return directory


def _client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, ui: bool | None = True
) -> TestClient:
    monkeypatch.setenv("TRUSTMESH_API_KEY", f"sha256:{hash_key(KEY)}")
    db = Database(url=f"sqlite:///{tmp_path / 'ui.db'}")
    return TestClient(create_app(db=db, synchronous=True, ui=ui))


def test_root_and_bare_prefix_redirect_to_the_console(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, console_dir: Path
) -> None:
    client = _client(tmp_path, monkeypatch)
    for path in ("/", "/ui"):
        response = client.get(path, follow_redirects=False)
        assert response.status_code == 307
        assert response.headers["location"] == "/ui/"


@pytest.mark.parametrize("path", ["/ui/", "/ui/index.html"])
def test_console_html_points_at_this_server_under_a_strict_csp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, console_dir: Path, path: str
) -> None:
    client = _client(tmp_path, monkeypatch)
    response = client.get(path)  # no API key: the console itself is public

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert API_META in response.text
    assert response.text.index(API_META) < response.text.index("<title>")
    csp = response.headers["content-security-policy"]
    for directive in (
        "default-src 'self'",
        "script-src 'self'",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "object-src 'none'",
    ):
        assert directive in csp
    assert "unsafe-eval" not in csp
    assert response.headers["cache-control"] == "no-cache"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_hashed_assets_are_cached_and_other_files_revalidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, console_dir: Path
) -> None:
    client = _client(tmp_path, monkeypatch)

    asset = client.get("/ui/assets/index-abc123.js")
    assert asset.status_code == 200
    assert asset.headers["cache-control"] == "public, max-age=31536000, immutable"

    sample = client.get("/ui/sample.json")
    assert sample.status_code == 200
    assert sample.headers["cache-control"] == "no-cache"

    assert client.get("/ui/missing.js").status_code == 404


def test_only_reads_of_the_console_skip_authentication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, console_dir: Path
) -> None:
    client = _client(tmp_path, monkeypatch)

    assert client.post("/ui/").status_code == 401
    assert client.get("/environments").status_code == 401
    authed = client.get("/environments", headers={"X-API-Key": KEY})
    assert authed.status_code == 200


def test_path_traversal_out_of_the_bundle_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, console_dir: Path
) -> None:
    (console_dir.parent / "secret.txt").write_text("do not serve", "utf-8")
    client = _client(tmp_path, monkeypatch)

    for path in ("/ui/../secret.txt", "/ui/%2e%2e/secret.txt", "/ui/..%2fsecret.txt"):
        response = client.get(path)
        assert response.status_code in {401, 404}, path
        assert "do not serve" not in response.text


def test_console_requests_are_not_audited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, console_dir: Path
) -> None:
    client = _client(tmp_path, monkeypatch)
    client.get("/ui/")
    client.get("/ui/assets/index-abc123.js")
    client.get("/", follow_redirects=False)
    client.get("/environments", headers={"X-API-Key": KEY})

    events = client.get("/audit", headers={"X-API-Key": KEY}).json()["events"]
    routes = {event["route"] for event in events}
    assert "/environments" in routes
    assert not any(route == "/" or route.startswith("/ui") for route in routes)


def test_console_is_off_unless_asked_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, console_dir: Path
) -> None:
    client = _client(tmp_path, monkeypatch, ui=None)
    # Not mounted: the public paths answer 404 without asking for a key.
    assert client.get("/ui/").status_code == 404
    assert client.get("/", follow_redirects=False).status_code == 404


def test_setting_turns_the_console_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, console_dir: Path
) -> None:
    monkeypatch.setenv("TRUSTMESH_UI", "true")
    client = _client(tmp_path, monkeypatch, ui=None)
    assert API_META in client.get("/ui/").text


def test_missing_bundle_is_a_clear_startup_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ui_module, "UI_DIR", tmp_path / "nothing")
    assert not ui_available()
    with pytest.raises(UIBundleMissingError, match=r"bundle_ui\.py"):
        _client(tmp_path, monkeypatch)


def test_index_without_head_is_refused(tmp_path: Path, console_dir: Path) -> None:
    (console_dir / "index.html").write_text("<html><body></body></html>", "utf-8")
    from fastapi import FastAPI

    with pytest.raises(UIBundleMissingError, match="<head>"):
        install_ui(FastAPI(), console_dir)


def test_serve_ui_reports_a_missing_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ui_module, "UI_DIR", tmp_path / "nothing")
    monkeypatch.setenv("TRUSTMESH_DATABASE_URL", f"sqlite:///{tmp_path / 'cli.db'}")
    result = CliRunner().invoke(cli_app, ["serve", "--dev", "--ui"])
    assert result.exit_code == 1
    assert "no bundled web console" in result.output


@pytest.mark.parametrize(
    ("method", "path", "public"),
    [
        ("GET", "/", True),
        ("HEAD", "/ui", True),
        ("GET", "/ui/", True),
        ("GET", "/ui/assets/x.js", True),
        ("POST", "/ui/", False),
        ("GET", "/uix", False),
        ("GET", "/environments", False),
        ("DELETE", "/", False),
    ],
)
def test_public_ui_paths(method: str, path: str, public: bool) -> None:
    assert is_public_ui_path(method, path) is public


@pytest.mark.skipif(
    not ui_available(), reason="console not bundled (scripts/bundle_ui.py)"
)
def test_the_real_bundle_is_self_contained(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client(tmp_path, monkeypatch)
    html = client.get("/ui/").text
    assert API_META in html
    assert "fonts.googleapis.com" not in html
    references = re.findall(r'(?:src|href)="([^"]+)"', html)
    assert references
    for reference in references:
        assert reference.startswith("./"), reference
        assert client.get("/ui/" + reference[2:]).status_code == 200, reference
