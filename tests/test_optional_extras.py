"""Every optional extra fails with an install hint when it is missing, and the
native matcher is used when present. Modules are hidden through sys.modules."""

from __future__ import annotations

import importlib
import sys
import types
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from typer.testing import CliRunner

from trustmesh.cli.main import app

ROOT = Path(__file__).resolve().parents[1]
STARTER = ROOT / "scenarios" / "starter-org" / "environment.json"


def _cli(*args: str) -> tuple[int, str]:
    result = CliRunner().invoke(app, list(args), env={"COLUMNS": "200", "NO_COLOR": "1"})
    return result.exit_code, " ".join(result.output.split())


def test_redis_rate_limiting_needs_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    from trustmesh.api.ratelimit import RedisRateLimiter

    monkeypatch.setitem(sys.modules, "redis.asyncio", None)
    with pytest.raises(RuntimeError, match=r"trustmesh\[redis\]"):
        RedisRateLimiter.from_url("redis://localhost:6379/0", 10, 60)


def test_serve_needs_the_api_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "uvicorn", None)
    code, out = _cli("serve", "--dev")
    assert code == 2 and "trustmesh[api]" in out


def test_org_ingest_needs_the_aws_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "trustmesh.ingest.live_aws_org", None)
    code, out = _cli("ingest", "aws-org", "--role-name", "Scanner")
    assert code == 2 and "trustmesh[aws]" in out


def test_networkx_export_needs_the_graph_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    from trustmesh.graph import build_graph
    from trustmesh.graph.export import to_networkx
    from trustmesh.ingest.scenarios import build_starter_org

    monkeypatch.setitem(sys.modules, "networkx", None)
    with pytest.raises(ImportError, match="'graph' extra"):
        to_networkx(build_graph(build_starter_org()))


def test_live_aws_needs_boto3(monkeypatch: pytest.MonkeyPatch) -> None:
    from trustmesh.ingest import live_aws

    monkeypatch.setitem(sys.modules, "boto3", None)
    with pytest.raises(ImportError, match=r"trustmesh\[aws\]"):
        live_aws._require_boto3()


def test_org_ingest_runs_without_botocore_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from trustmesh.ingest import live_aws_org

    monkeypatch.setitem(sys.modules, "botocore.config", None)
    assert live_aws_org._retry_config() is None


def test_the_notifier_base_has_no_delivery() -> None:
    from trustmesh.monitor.integrations import _HttpNotifier

    with pytest.raises(NotImplementedError):
        _HttpNotifier({}).notify(None)  # type: ignore[arg-type]


def test_a_package_without_migrations_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from trustmesh.store import migrate

    empty = SimpleNamespace(get_current_head=lambda: None)
    monkeypatch.setattr(
        migrate.ScriptDirectory, "from_config", staticmethod(lambda config: empty)
    )
    with pytest.raises(RuntimeError, match="no migrations"):
        migrate.head_revision()


def _module(name: str, **attrs: Any) -> types.ModuleType:
    module = types.ModuleType(name)
    module.__path__ = []  # a package, so submodules can be imported under it
    for key, value in attrs.items():
        setattr(module, key, value)
    return module


def test_gcp_default_session_uses_application_default_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from trustmesh.gcp import catalog

    seen: dict[str, Any] = {}

    def default(scopes: list[str]) -> tuple[str, str]:
        seen["scopes"] = scopes
        return "credentials", "project"

    requests = _module(
        "google.auth.transport.requests",
        AuthorizedSession=lambda creds: ("session", creds),
    )
    transport = _module("google.auth.transport", requests=requests)
    auth = _module("google.auth", default=default, transport=transport)
    google = _module("google", auth=auth)
    for name, module in (
        ("google", google),
        ("google.auth", auth),
        ("google.auth.transport", transport),
        ("google.auth.transport.requests", requests),
    ):
        monkeypatch.setitem(sys.modules, name, module)
    assert catalog.default_session() == ("session", "credentials")
    assert seen["scopes"] == ["https://www.googleapis.com/auth/cloud-platform.read-only"]


@pytest.fixture
def matching(monkeypatch: pytest.MonkeyPatch) -> Iterator[types.ModuleType]:
    from trustmesh.policy import matching as module

    yield module
    monkeypatch.undo()
    importlib.reload(module)  # back to whatever this machine really has


def test_the_native_core_is_used_when_installed(
    matching: types.ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    core = _module(
        "trustmesh_core",
        __version__="9.9.9",
        wildcard_match=lambda pattern, text, ci: pattern == text,
        expand_matches=lambda patterns, candidates, ci: list(candidates),
    )
    monkeypatch.setitem(sys.modules, "trustmesh_core", core)
    importlib.reload(matching)
    assert matching.HAVE_NATIVE
    assert matching.backend_name() == "native trustmesh_core 9.9.9"
    assert matching.action_match("iam:PassRole", "iam:PassRole")
    assert matching.expand_matches(["x"], ["a", "b"]) == ["a", "b"]
    del core.__version__
    importlib.reload(matching)
    assert matching.backend_name() == "native trustmesh_core unknown"


def test_the_python_matcher_is_the_fallback(
    matching: types.ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "trustmesh_core", None)
    importlib.reload(matching)
    assert not matching.HAVE_NATIVE
    assert matching.backend_name() == "python reference"
    assert matching.action_match("iam:Pass*", "iam:PassRole")
