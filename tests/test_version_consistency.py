"""Every shipped artifact must carry the same version as ``trustmesh.__version__``.

The Python package is the single source of truth. The native core (Cargo.toml),
the frontend (package.json and its lockfile), and the Helm chart are bumped with it
at every release; this test fails the build if any of them drifts.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from trustmesh import __version__

ROOT = Path(__file__).resolve().parent.parent

SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?$"
)


def test_version_is_pep440_semver() -> None:
    assert SEMVER.match(__version__), __version__


def test_core_crate_matches() -> None:
    cargo = tomllib.loads((ROOT / "packages/core/Cargo.toml").read_text("utf-8"))
    assert cargo["package"]["version"] == _cargo_form(__version__)


def test_frontend_matches() -> None:
    pkg = json.loads((ROOT / "frontend/package.json").read_text("utf-8"))
    lock = json.loads((ROOT / "frontend/package-lock.json").read_text("utf-8"))
    assert pkg["version"] == __version__
    assert lock["version"] == __version__
    assert lock["packages"][""]["version"] == __version__


def test_helm_chart_matches() -> None:
    chart = (ROOT / "infra/helm/Chart.yaml").read_text("utf-8")
    version = re.search(r"^version:\s*(\S+)\s*$", chart, re.M)
    app_version = re.search(r'^appVersion:\s*"?([^"\s]+)"?\s*$', chart, re.M)
    assert version and version.group(1) == _cargo_form(__version__)
    assert app_version and app_version.group(1) == __version__


def test_changelog_has_section_for_version() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text("utf-8")
    assert "## [Unreleased]" in changelog
    if not re.search(r"\.dev\d+$", __version__):
        assert f"## [{__version__}]" in changelog


def _cargo_form(version: str) -> str:
    """Cargo and Helm need SemVer pre-release syntax (``2.0.0-rc1``)."""

    match = re.match(r"^(\d+\.\d+\.\d+)((?:a|b|rc)\d+|\.dev\d+)?", version)
    assert match, version
    base, pre = match.group(1), match.group(2)
    if not pre:
        return base
    return f"{base}-{pre.lstrip('.')}"
