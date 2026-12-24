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


@pytest.mark.parametrize(
    ("settings", "setting"),
    [
        ({"api_keys": "zq-old-7:team-a"}, "TRUSTMESH_API_KEYS"),
        ({"api_keys": f"{config_entry('k', 'a')},zq-bare-7"}, "TRUSTMESH_API_KEYS"),
        ({"api_key": "zq-solo:with:colons"}, "TRUSTMESH_API_KEY"),
    ],
)
def test_plaintext_entries_are_refused_without_echoing_the_key(
    settings: dict[str, str], setting: str
) -> None:
    with pytest.raises(KeyConfigError) as info:
        load_keyring(Settings(**settings))
    message = str(info.value)
    assert setting in message and "trustmesh keys hash" in message
    for secret in ("zq-old-7", "zq-bare-7", "zq-solo"):
        assert secret not in message


def test_a_hashed_single_key_belongs_to_the_default_tenant() -> None:
    ring = load_keyring(Settings(api_key=f"sha256:{hash_key('solo')}"))
    solo = ring.authenticate("solo")
    assert solo is not None and solo.tenant == "default"


def test_same_key_for_two_tenants_is_a_config_error() -> None:
    with pytest.raises(KeyConfigError):
        load_keyring(
            Settings(api_keys=f"{config_entry('k', 'a')},{config_entry('k', 'b')}")
        )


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


def test_require_auth_is_the_default() -> None:
    assert Settings.model_fields["require_auth"].default is True


def test_the_default_refuses_to_start_without_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("TRUSTMESH_REQUIRE_AUTH")
    with pytest.raises(AuthConfigurationError) as info:
        _client(tmp_path, "refuse")
    assert "trustmesh keys generate" in str(info.value)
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


def test_explicit_open_mode_runs_with_a_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # TRUSTMESH_REQUIRE_AUTH=false (set for the suite) runs open behind a gateway.
    client = _client(tmp_path, "open")
    assert client.get("/environments").status_code == 200
    assert "api_open_mode" in capsys.readouterr().out


def test_dev_mode_runs_open_with_its_own_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("TRUSTMESH_REQUIRE_AUTH")
    assert _client(tmp_path, "devmode", dev=True).get("/environments").status_code == 200
    assert "api_open_dev_mode" in capsys.readouterr().out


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
    monkeypatch.delenv("TRUSTMESH_REQUIRE_AUTH")
    monkeypatch.delenv("TRUSTMESH_API_KEYS", raising=False)
    monkeypatch.delenv("TRUSTMESH_API_KEY", raising=False)
    monkeypatch.setenv("TRUSTMESH_DATABASE_URL", "sqlite://")
    result = CliRunner().invoke(cli, ["serve"])
    assert result.exit_code == 1
    assert "no API keys are configured" in " ".join(result.output.split())


def test_cli_serve_reports_a_plaintext_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTMESH_API_KEYS", "old-key:team-a")
    monkeypatch.setenv("TRUSTMESH_DATABASE_URL", "sqlite://")
    result = CliRunner().invoke(cli, ["serve"])
    assert result.exit_code == 1
    output = " ".join(result.output.split())
    assert "plaintext API key" in output and "old-key" not in output


def test_cli_serve_dev_refuses_public_bind() -> None:
    result = CliRunner().invoke(cli, ["serve", "--dev", "--host", "0.0.0.0"])
    assert result.exit_code != 0
