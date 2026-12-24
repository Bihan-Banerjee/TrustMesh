"""``trustmesh doctor``: every check reports the right status and changes nothing."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from typer.testing import CliRunner

from trustmesh import __version__, doctor
from trustmesh.api.keys import config_entry
from trustmesh.cli.main import app as cli_app
from trustmesh.config import Settings
from trustmesh.doctor import (
    Check,
    check_auth,
    check_database,
    check_extras,
    check_matcher,
    check_queue,
    check_terminal,
    check_tracing,
    declared_extras,
    exit_code,
    redact_url,
    run_checks,
)
from trustmesh.store import Database
from trustmesh.store.migrate import head_revision, upgrade_database


def _settings(**values: Any) -> Settings:
    return Settings(**values)


def _only(checks: list[Check]) -> Check:
    assert len(checks) == 1, checks
    return checks[0]


# --- helpers ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        (
            "postgresql+psycopg://tm:s3cret@db:5432/tm",
            "postgresql+psycopg://tm:***@db:5432/tm",
        ),
        ("redis://:hunter2@redis:6379/0", "redis://:***@redis:6379/0"),
        ("redis://redis:6379/0", "redis://redis:6379/0"),
        ("sqlite:///trustmesh.db", "sqlite:///trustmesh.db"),
    ],
)
def test_redact_url_hides_passwords(url: str, shown: str) -> None:
    assert redact_url(url) == shown


def test_declared_extras_come_from_the_package_metadata() -> None:
    extras = declared_extras()
    assert {"native", "api", "aws", "redis"} <= extras.keys()
    assert not {"all", "dev", "bench"} & extras.keys()
    assert extras["native"] == ["trustmesh-core"]
    assert "fastapi" in extras["api"]


# --- extras and matcher ---------------------------------------------------------


def test_extras_report_installed_partial_and_missing() -> None:
    checks = check_extras(
        {
            "present": ["pydantic"],
            "partial": ["pydantic", "trustmesh-no-such-dist"],
            "absent": ["trustmesh-no-such-dist"],
        }
    )
    by_name = {c.name: c for c in checks}
    assert by_name["present"].status == "ok"
    assert by_name["present"].detail.startswith("pydantic ")
    assert by_name["partial"].status == "warn"
    assert "missing trustmesh-no-such-dist" in by_name["partial"].detail
    assert by_name["absent"].status == "info"
    assert "pip install 'trustmesh[absent]'" in by_name["absent"].detail


def test_extras_without_metadata_say_so() -> None:
    assert _only(check_extras({})).status == "info"


def test_matcher_python_fallback_is_informational(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import trustmesh.policy.matching as matching

    monkeypatch.setattr(matching, "backend_name", lambda: "python")
    check = _only(check_matcher())
    assert check.status == "info"
    assert "trustmesh[native]" in check.detail


def test_matcher_version_skew_is_a_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    import trustmesh.policy.matching as matching

    monkeypatch.setattr(matching, "backend_name", lambda: "native trustmesh_core 0.9.0")
    monkeypatch.setattr(doctor, "_dist_version", lambda name: "0.9.0")
    check = _only(check_matcher())
    assert check.status == "warn"
    assert f"differs from trustmesh {__version__}" in check.detail


def test_matcher_matching_versions_are_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    import trustmesh.policy.matching as matching

    monkeypatch.setattr(
        matching, "backend_name", lambda: f"native trustmesh_core {__version__}"
    )
    monkeypatch.setattr(doctor, "_dist_version", lambda name: __version__)
    assert _only(check_matcher()).status == "ok"


# --- database --------------------------------------------------------------------


def test_missing_sqlite_file_is_reported_and_not_created(tmp_path: Path) -> None:
    path = tmp_path / "never.db"
    check = _only(check_database(_settings(database_url=f"sqlite:///{path}")))
    assert check.status == "info"
    assert "not created yet" in check.detail
    assert not path.exists()


def test_migrated_database_is_ok(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'ok.db'}"
    upgrade_database(url)
    check = _only(check_database(_settings(database_url=url)))
    assert check.status == "ok"
    assert head_revision() in check.detail


def test_empty_database_needs_an_upgrade(tmp_path: Path) -> None:
    path = tmp_path / "empty.db"
    sqlite3.connect(path).close()
    check = _only(check_database(_settings(database_url=f"sqlite:///{path}")))
    assert check.status == "warn"
    assert "empty" in check.detail


def test_service_created_database_can_be_adopted(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'adopt.db'}"
    Database(url=url)  # create_all, no alembic_version
    check = _only(check_database(_settings(database_url=url)))
    assert check.status == "warn"
    assert "adopts it" in check.detail


def test_older_revision_is_behind(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'old.db'}"
    upgrade_database(url, "0001_initial")
    check = _only(check_database(_settings(database_url=url)))
    assert check.status == "warn"
    assert "at 0001_initial" in check.detail


def test_unreachable_postgres_fails_without_leaking_the_password() -> None:
    pytest.importorskip("psycopg")
    url = "postgresql+psycopg://tm:do-not-print@127.0.0.1:1/tm"
    check = _only(check_database(_settings(database_url=url)))
    assert check.status == "fail"
    assert "do-not-print" not in check.detail
    assert "tm:***@127.0.0.1:1" in check.detail


def test_database_without_the_api_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor, "_installed", lambda module: False)
    check = _only(check_database(_settings()))
    assert check.status == "info"
    assert "'api' extra" in check.detail


# --- queue, auth, tracing --------------------------------------------------------


def test_in_process_queue_needs_no_redis() -> None:
    def never(url: str) -> None:  # pragma: no cover - must not be called
        raise AssertionError("pinged Redis")

    checks = check_queue(_settings(), ping=never)
    assert [c.status for c in checks] == ["ok", "ok"]


def test_reachable_redis_is_ok() -> None:
    seen: list[str] = []
    settings = _settings(queue_backend="redis", redis_url="redis://:pw@cache:6379/0")
    checks = check_queue(settings, ping=seen.append)
    assert seen == ["redis://:pw@cache:6379/0"]
    redis_check = checks[-1]
    assert redis_check.status == "ok"
    assert redis_check.detail == "redis://:***@cache:6379/0: reachable"


def test_unreachable_redis_fails() -> None:
    def refuse(url: str) -> None:
        raise ConnectionError("connection refused")

    settings = _settings(rate_limit_backend="redis", redis_url="redis://:pw@cache:6379")
    check = check_queue(settings, ping=refuse)[-1]
    assert check.status == "fail"
    assert "pw" not in check.detail.replace("***", "")
    assert "ConnectionError: connection refused" in check.detail


def test_redis_backend_without_the_redis_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor, "_installed", lambda module: module != "redis")
    settings = _settings(queue_backend="redis", redis_url="redis://cache:6379")
    check = check_queue(settings, ping=lambda url: None)[-1]
    assert check.status == "fail"
    assert "'redis' extra" in check.detail


def test_auth_states() -> None:
    open_api = _only(check_auth(_settings(require_auth=False)))
    assert open_api.status == "warn"
    assert "unauthenticated requests" in open_api.detail

    # Without keys only 'serve' is affected, so it is a warning, not a failure.
    keyless = _only(check_auth(_settings(require_auth=True)))
    assert keyless.status == "warn"
    assert "refuses to start" in keyless.detail

    hashed = _only(check_auth(_settings(api_keys=config_entry("k" * 32, "team-a"))))
    assert hashed.status == "ok"
    assert hashed.detail == "1 key(s) for 1 tenant(s); every request needs one"
    assert "k" * 32 not in hashed.detail

    plaintext = _only(check_auth(_settings(api_keys="legacy-key:team-b")))
    assert plaintext.status == "fail"
    assert "plaintext API key" in plaintext.detail
    assert "legacy-key" not in plaintext.detail

    broken = _only(check_auth(_settings(api_keys="sha256:nothex:team")))
    assert broken.status == "fail"


def test_tracing_states(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _only(check_tracing(_settings())).status == "info"

    monkeypatch.setattr(doctor, "_installed", lambda module: False)
    assert _only(check_tracing(_settings(otel_enabled=True))).status == "fail"

    monkeypatch.setattr(doctor, "_installed", lambda module: True)
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318")
    check = _only(check_tracing(_settings(otel_enabled=True)))
    assert check.status == "ok"
    assert "http://collector:4318" in check.detail


# --- terminal --------------------------------------------------------------------


def _console(encoding: str = "utf-8", terminal: bool = True) -> SimpleNamespace:
    return SimpleNamespace(
        size=(120, 40), is_terminal=terminal, encoding=encoding, color_system="truecolor"
    )


@pytest.mark.parametrize(
    ("env", "encoding", "expected"),
    [
        ({"KITTY_WINDOW_ID": "1"}, "utf-8", "would use kitty (environment hint)"),
        (
            {"TERM_PROGRAM": "iTerm.app"},
            "utf-8",
            "would use iterm (TERM_PROGRAM=iTerm.app)",
        ),
        ({"TERM_PROGRAM": "WezTerm"}, "utf-8", "would use iterm (TERM_PROGRAM=WezTerm)"),
        ({"WT_SESSION": "x"}, "utf-8", "would use braille (unicode text cells)"),
        ({}, "cp1252", "would use ascii (the encoding is not UTF-8)"),
    ],
)
def test_terminal_graphics_hints(
    env: dict[str, str], encoding: str, expected: str
) -> None:
    checks = {c.name: c for c in check_terminal(env, _console(encoding))}
    assert expected in checks["graphics"].detail
    assert checks["output"].detail.startswith("interactive terminal, 120x40")
    assert checks["color"].detail == "truecolor"


def test_terminal_graphics_without_numpy(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    monkeypatch.setitem(sys.modules, "trustmesh.render3d.detect", None)
    checks = {c.name: c for c in check_terminal({}, _console())}
    assert "pip install 'trustmesh[tui]'" in checks["graphics"].detail


def test_terminal_respects_no_color() -> None:
    checks = {c.name: c for c in check_terminal({"NO_COLOR": "1"}, _console())}
    assert checks["color"].detail == "disabled by NO_COLOR"


# --- the whole report ----------------------------------------------------------------


def test_invalid_settings_fail_the_configuration_check() -> None:
    def broken() -> Settings:
        raise ValueError("TRUSTMESH_QUEUE_BACKEND=redis requires TRUSTMESH_REDIS_URL")

    checks = run_checks(broken)
    config = next(c for c in checks if c.section == "configuration")
    assert config.status == "fail"
    assert not any(c.section in {"database", "auth"} for c in checks)
    assert exit_code(checks) == 1


def test_exit_code_strictness() -> None:
    warn = [Check("s", "n", "warn", "")]
    assert exit_code(warn) == 0
    assert exit_code(warn, strict=True) == 1
    assert exit_code([Check("s", "n", "info", "")], strict=True) == 0


def test_cli_json_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "cli.db"
    monkeypatch.setenv("TRUSTMESH_DATABASE_URL", f"sqlite:///{path}")
    monkeypatch.delenv("TRUSTMESH_API_KEYS", raising=False)
    monkeypatch.delenv("TRUSTMESH_API_KEY", raising=False)

    result = CliRunner().invoke(cli_app, ["doctor", "--json"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["version"] == __version__
    assert payload["ok"] is True
    sections = {check["section"] for check in payload["checks"]}
    assert {"runtime", "matcher", "extras", "database", "auth", "terminal"} <= sections
    assert not path.exists()  # doctor creates nothing

    strict = CliRunner().invoke(cli_app, ["doctor", "--strict"])
    assert strict.exit_code == 1  # the open API is a warning
    assert "trustmesh doctor" in strict.output


def test_cli_exits_1_on_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    # A plaintext key is a configuration error 'serve' would refuse.
    monkeypatch.setenv("TRUSTMESH_API_KEYS", "legacy-key:team-b")
    monkeypatch.delenv("TRUSTMESH_API_KEY", raising=False)
    result = CliRunner().invoke(cli_app, ["doctor"])
    assert result.exit_code == 1
    assert "1 failed" in result.output
