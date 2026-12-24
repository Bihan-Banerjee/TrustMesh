"""Suite-wide pytest options."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _api_runs_open_in_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    """Most API tests build the app without keys, which 2.0 refuses by default.

    Tests of authentication set keys, and tests of the default delete this
    variable (``monkeypatch.delenv("TRUSTMESH_REQUIRE_AUTH")``).
    """

    monkeypatch.setenv("TRUSTMESH_REQUIRE_AUTH", "false")


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--snapshot-update",
        action="store_true",
        default=False,
        help="Rewrite the TUI SVG snapshots instead of comparing against them.",
    )
