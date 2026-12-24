"""Edge cases of `trustmesh doctor`: odd URLs, missing metadata, and optional pieces."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from trustmesh import doctor


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        ("http://[::1", "<unparseable url>"),
        # Regression: a bad port used to raise instead of being hidden.
        ("redis://user:pw@cache:notaport/0", "<unparseable url>"),
        ("postgresql://user:pw@db/tm", "postgresql://user:***@db/tm"),
        ("postgresql://user:pw@db:5432/tm", "postgresql://user:***@db:5432/tm"),
    ],
)
def test_redact_url(url: str, shown: str) -> None:
    assert doctor.redact_url(url) == shown


def test_installed_handles_broken_lookups() -> None:
    assert not doctor._installed("no_such_package_xyz.sub")
    assert doctor._installed("json")


def test_no_metadata_means_no_extras(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(name: str) -> list[str]:
        raise doctor.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(doctor.metadata, "requires", missing)
    assert doctor.declared_extras() == {}


def test_a_bundled_console_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "ui_static").mkdir()
    (tmp_path / "ui_static" / "index.html").write_text("<html></html>", "utf-8")
    monkeypatch.setattr(doctor, "PACKAGE_DIR", tmp_path)
    (check,) = doctor.check_web_console()
    assert check.status == "ok"


def test_in_memory_and_uri_sqlite_are_never_missing() -> None:
    assert doctor._sqlite_missing("sqlite://") is None
    assert doctor._sqlite_missing("sqlite:///:memory:") is None
    assert doctor._sqlite_missing("postgresql://db/tm") is None


def test_redis_ping_closes_the_client(monkeypatch: pytest.MonkeyPatch) -> None:
    import redis

    calls: list[str] = []
    client = SimpleNamespace(
        ping=lambda: calls.append("ping"), close=lambda: calls.append("close")
    )
    monkeypatch.setattr(redis.Redis, "from_url", staticmethod(lambda *a, **k: client))
    doctor._redis_ping("redis://localhost:6379/0")
    assert calls == ["ping", "close"]


def test_auth_without_the_api_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor, "_installed", lambda module: module != "fastapi")
    (check,) = doctor.check_auth(SimpleNamespace())
    assert check.status == "info" and "'api' extra" in check.detail


def test_a_source_checkout_without_the_console(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(doctor, "PACKAGE_DIR", tmp_path)
    (check,) = doctor.check_web_console()
    assert check.status == "info" and "not bundled" in check.detail
