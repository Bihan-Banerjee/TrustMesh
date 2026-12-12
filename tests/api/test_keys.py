"""API key parsing, hashing, rotation, and the startup auth posture."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from trustmesh.api import create_app
from trustmesh.api.keys import (
    KeyConfigError,
    config_entry,
    generate_key,
    hash_key,
    load_keyring,
    parse_entry,
)
from trustmesh.api.security import AuthConfigurationError
from trustmesh.cli.main import app as cli
from trustmesh.config import Settings
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.store import Database


def _client(tmp_path: Path, name: str, dev: bool = False) -> TestClient:
    db = Database(url=f"sqlite:///{tmp_path / f'{name}.db'}")
    return TestClient(create_app(db=db, synchronous=True, dev=dev))


def test_hashed_entry_round_trip() -> None:
    key = generate_key()
    assert key.startswith("tm_") and len(key) > 40
    entry = parse_entry(config_entry(key, "team-a"))
    assert entry.tenant == "team-a"
    assert entry.hashed_in_config
    assert entry.digest == hashlib.sha256(key.encode()).digest()
    assert entry.key_id == hash_key(key)[:12]


@pytest.mark.parametrize(
    "bad",
    [
        "sha256:nothex:team",
        "sha256:" + "a" * 63 + ":team",
        "sha256:" + "a" * 64 + ":bad tenant!",
        ":team",
    ],
)
def test_malformed_entries_are_rejected(bad: str) -> None:
    with pytest.raises(KeyConfigError):
        parse_entry(bad)


def test_plaintext_entries_still_work_but_are_flagged() -> None:
    ring = load_keyring(
        Settings(api_keys="old-key:legacy team", api_key="solo:with:colons")
    )
    assert ring.plaintext_count == 2
    legacy = ring.authenticate("old-key")
    solo = ring.authenticate("solo:with:colons")
    assert legacy is not None and legacy.tenant == "legacy team"
    # A lone TRUSTMESH_API_KEY is used whole, exactly as in 1.0.
    assert solo is not None and solo.tenant == "default"


def test_same_key_for_two_tenants_is_a_config_error() -> None:
    with pytest.raises(KeyConfigError):
        load_keyring(Settings(api_keys=f"k:a,{config_entry('k', 'b')}"))


def test_authenticate_rejects_wrong_and_empty_keys() -> None:
    ring = load_keyring(Settings(api_keys=config_entry("right", "t")))
    assert ring.authenticate("wrong") is None
    assert ring.authenticate("") is None
    assert ring.authenticate(None) is None


def test_hashed_keys_authenticate_and_rotate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old, new = generate_key(), generate_key()
    monkeypatch.setenv(
        "TRUSTMESH_API_KEYS",
        f"{config_entry(old, 'team-a')},{config_entry(new, 'team-a')}",
    )
    client = _client(tmp_path, "rotate")
    env = build_starter_org().model_dump(mode="json", exclude_none=True)

    assert (
        client.post("/environments", json=env, headers={"X-API-Key": old}).status_code
        == 200
    )
    # The second key of the same tenant sees the same data (rotation in progress).
    seen = client.get(
        "/environments/starter-org", headers={"Authorization": f"Bearer {new}"}
    )
    assert seen.status_code == 200
    denied = client.get("/environments/starter-org", headers={"X-API-Key": "tm_nope"})
    assert denied.status_code == 401
    assert denied.headers["content-type"].startswith("application/problem+json")
    assert denied.headers["www-authenticate"].startswith("Bearer")


def test_require_auth_refuses_to_start_without_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTMESH_REQUIRE_AUTH", "true")
    with pytest.raises(AuthConfigurationError):
        _client(tmp_path, "refuse")
    # --dev is the explicit local escape hatch.
    assert _client(tmp_path, "dev", dev=True).get("/environments").status_code == 200


def test_require_auth_with_keys_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRUSTMESH_REQUIRE_AUTH", "true")
    monkeypatch.setenv("TRUSTMESH_API_KEYS", config_entry("k", "t"))
    client = _client(tmp_path, "withkeys")
    assert client.get("/environments").status_code == 401
    assert client.get("/environments", headers={"X-API-Key": "k"}).status_code == 200


def test_open_mode_logs_a_deprecation_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _client(tmp_path, "open")
    assert "api_open_mode_deprecated" in capsys.readouterr().out


def test_redis_backend_requires_url() -> None:
    with pytest.raises(ValueError):
        Settings(rate_limit_backend="redis")


def test_cli_keys_generate_and_hash() -> None:
    runner = CliRunner()
    generated = runner.invoke(
        cli, ["keys", "generate", "--tenant", "team-a", "--count", "2"]
    )
    assert generated.exit_code == 0
    assert generated.output.count("sha256:") >= 4  # two entries, plus the env line

    hashed = runner.invoke(cli, ["keys", "hash", "--tenant", "team-a"], input="abc\n")
    assert hashed.exit_code == 0
    assert hashed.output.strip() == f"sha256:{hash_key('abc')}:team-a"

    bad = runner.invoke(cli, ["keys", "generate", "--tenant", "no spaces"])
    assert bad.exit_code != 0


@pytest.mark.parametrize("bom", ["\ufeff", "\u00ef\u00bb\u00bf"])
def test_cli_keys_hash_ignores_a_byte_order_mark(bom: str) -> None:
    # Windows PowerShell 5.1 prefixes piped input with a UTF-8 BOM; hashing it
    # would produce an entry that never matches the real key.
    hashed = CliRunner().invoke(
        cli, ["keys", "hash", "--tenant", "team-a"], input=f"{bom}tm_abc\r\n"
    )
    assert hashed.exit_code == 0
    assert hashed.output.strip() == f"sha256:{hash_key('tm_abc')}:team-a"


def test_cli_serve_reports_auth_misconfiguration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTMESH_REQUIRE_AUTH", "true")
    monkeypatch.setenv("TRUSTMESH_DATABASE_URL", "sqlite://")
    result = CliRunner().invoke(cli, ["serve"])
    assert result.exit_code == 1
    assert "TRUSTMESH_REQUIRE_AUTH" in result.output


def test_cli_serve_dev_refuses_public_bind() -> None:
    result = CliRunner().invoke(cli, ["serve", "--dev", "--host", "0.0.0.0"])
    assert result.exit_code != 0
