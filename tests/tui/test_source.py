"""Data sources: local files and the API (urlopen faked, no network)."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from tests.tui.conftest import STARTER
from trustmesh.tui.source import ApiSource, FileSource, SourceError, StaticSource


class _Response(io.BytesIO):
    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _fake(
    monkeypatch: pytest.MonkeyPatch, routes: dict[str, Any]
) -> list[urllib.request.Request]:
    seen: list[urllib.request.Request] = []

    def urlopen(request: urllib.request.Request, timeout: float = 0) -> _Response:
        seen.append(request)
        path = request.full_url.split("://", 1)[1].split("/", 1)[1]
        answer = routes.get("/" + path)
        if isinstance(answer, int):
            raise urllib.error.HTTPError(request.full_url, answer, "err", {}, None)  # type: ignore[arg-type]
        if isinstance(answer, Exception):
            raise answer
        return _Response(json.dumps(answer).encode() if answer is not None else b"")

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    return seen


def test_file_source(starter_report: dict[str, Any]) -> None:
    source = FileSource(STARTER)
    assert source.label == str(STARTER)
    assert len(source.report()["findings"]) == 6
    assert len(source.timeline("starter-org")) >= 2
    assert source.timeline("no-history") == []
    with pytest.raises(SourceError, match="no such file"):
        FileSource(Path("missing.json")).report()


def test_bad_file(tmp_path: Path) -> None:
    bad = tmp_path / "env.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(SourceError, match="could not load"):
        FileSource(bad).report()


def test_api_source_sends_the_key_only_in_the_header(
    monkeypatch: pytest.MonkeyPatch, starter_report: dict[str, Any]
) -> None:
    seen = _fake(
        monkeypatch,
        {
            "/environments/env%2F1/report": starter_report,
            "/timelines/starter-org": {
                "points": [{"captured_at": "2026-01-01", "escalation_paths": 1}, "junk"]
            },
        },
    )
    source = ApiSource("http://api.test/", "env/1", "secret-key")
    assert source.label == "http://api.test (env/1)"
    assert source.report()["environment_id"] == starter_report["environment_id"]
    assert source.timeline("starter-org") == [
        {"captured_at": "2026-01-01", "escalation_paths": 1}
    ]
    request = seen[0]
    assert request.get_header("X-api-key") == "secret-key"
    assert "secret-key" not in request.full_url


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (401, "TRUSTMESH_API_KEY"),
        (404, "not found"),
        (500, "answered 500"),
        (urllib.error.URLError("refused"), "could not reach"),
        ({"not": "a report"}, "not a report"),
    ],
)
def test_api_errors_are_readable(
    monkeypatch: pytest.MonkeyPatch, answer: Any, message: str
) -> None:
    _fake(monkeypatch, {"/environments/e/report": answer, "/timelines/x": 500})
    source = ApiSource("https://api.test", "e")
    with pytest.raises(SourceError, match=message):
        source.report()
    assert source.timeline("x") == []


def test_api_non_json(monkeypatch: pytest.MonkeyPatch) -> None:
    def urlopen(request: urllib.request.Request, timeout: float = 0) -> _Response:
        return _Response(b"<html>")

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    with pytest.raises(SourceError, match="did not return JSON"):
        ApiSource("http://api.test", "e").report()


@pytest.mark.parametrize("url", ["ftp://x", "api.test", "file:///etc/passwd"])
def test_api_url_must_be_http(url: str) -> None:
    with pytest.raises(SourceError, match="http"):
        ApiSource(url, "e")


def test_static_source() -> None:
    assert StaticSource({"findings": []}).timeline("x") == []
