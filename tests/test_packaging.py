"""Distribution metadata stays complete and consistent (PyPI readiness)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

import yaml

from trustmesh import __version__

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "packages" / "trustmesh" / "trustmesh"


def _toml(path: Path) -> dict[str, Any]:
    return tomllib.loads(path.read_text("utf-8"))


PROJECT = _toml(ROOT / "pyproject.toml")["project"]
CORE = _toml(ROOT / "packages" / "core" / "pyproject.toml")["project"]
CARGO = _toml(ROOT / "packages" / "core" / "Cargo.toml")


def _python_classifiers(project: dict[str, Any]) -> set[str]:
    prefix = "Programming Language :: Python :: 3."
    return {
        c[len("Programming Language :: Python :: ") :]
        for c in project["classifiers"]
        if c.startswith(prefix)
    }


def test_license_is_an_spdx_expression_with_the_file() -> None:
    for project in (PROJECT, CORE):
        assert project["license"] == "MIT"
        assert project["license-files"] == ["LICENSE"]
        # PEP 639: a license expression replaces the License :: classifiers.
        assert not [c for c in project["classifiers"] if c.startswith("License ::")]
    core_license = (ROOT / "packages" / "core" / "LICENSE").read_bytes()
    assert core_license == (ROOT / "LICENSE").read_bytes()


def test_project_urls() -> None:
    urls = PROJECT["urls"]
    assert {"Homepage", "Documentation", "Changelog", "Issues", "Source"} <= urls.keys()
    assert urls["Documentation"] == "https://bihan-banerjee.github.io/TrustMesh/"
    for url in [*urls.values(), *CORE["urls"].values()]:
        assert url.startswith(
            (
                "https://github.com/Bihan-Banerjee/TrustMesh",
                "https://bihan-banerjee.github.io/TrustMesh/",
            )
        ), url


def test_supported_pythons_agree_everywhere() -> None:
    supported = _python_classifiers(PROJECT)
    assert supported == {"3.11", "3.12", "3.13"}
    assert _python_classifiers(CORE) == supported
    assert PROJECT["requires-python"] == CORE["requires-python"] == ">=3.11"
    # The abi3 floor of the native core is the oldest supported Python.
    features = CARGO["features"]["extension-module"]
    assert "pyo3/abi3-py311" in features
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    matrix = ci["jobs"]["python"]["strategy"]["matrix"]["python-version"]
    assert set(matrix) == supported


def test_all_extra_covers_every_user_extra() -> None:
    extras = PROJECT["optional-dependencies"]
    # Contributor tooling, not features: dev (tests), bench (charts), docs (site).
    user_extras = set(extras) - {"all", "dev", "bench", "docs"}
    (requirement,) = extras["all"]
    match = re.fullmatch(r"trustmesh\[([a-z0-9_,-]+)\]", requirement)
    assert match, requirement
    assert set(match.group(1).split(",")) == user_extras


def test_native_extra_accepts_this_release_of_the_core() -> None:
    (requirement,) = PROJECT["optional-dependencies"]["native"]
    match = re.fullmatch(r"trustmesh-core>=(\d+)\.(\d+)\.(\d+),<(\d+)", requirement)
    assert match, requirement
    low = tuple(int(part) for part in match.groups()[:3])
    current = tuple(int(part) for part in re.findall(r"\d+", __version__)[:3])
    assert low <= current
    assert current[0] < int(match.group(4))


def test_typed_package_marker() -> None:
    assert (PACKAGE / "py.typed").is_file()
    assert "Typing :: Typed" in PROJECT["classifiers"]


def test_readme_renders_on_pypi() -> None:
    readme = (ROOT / "README.md").read_text("utf-8")
    relative = re.findall(r"\]\((?!https?://|#|mailto:)([^)]+)\)", readme)
    assert relative == [], f"relative links break on PyPI: {relative}"
    assert "<img" not in readme or 'src="http' in readme
    assert "## Resume bullets" not in readme
    assert (ROOT / "docs" / "resume-bullets.md").is_file()


def test_sdist_and_wheel_configuration() -> None:
    hatch = _toml(ROOT / "pyproject.toml")["tool"]["hatch"]["build"]
    assert "packages/trustmesh/trustmesh/ui_static/**" in hatch["artifacts"]
    include = hatch["targets"]["sdist"]["include"]
    # Anchored, so same-named files elsewhere in the repository stay out.
    assert all(pattern.startswith("/") for pattern in include), include
    gitignore = (ROOT / ".gitignore").read_text("utf-8")
    assert "packages/trustmesh/trustmesh/ui_static/" in gitignore


def test_console_build_works_offline_at_any_path() -> None:
    vite = (ROOT / "frontend" / "vite.config.ts").read_text("utf-8")
    assert 'base: "./"' in vite
    index = (ROOT / "frontend" / "index.html").read_text("utf-8")
    assert "fonts.googleapis.com" not in index
    assert "fonts.gstatic.com" not in index
