"""The documentation site: generated pages are current, and every page exists.

``mkdocs build --strict`` runs in the docs workflow; these checks need no MkDocs,
so a stale reference page or a renamed README section fails the test suite too.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
SNIPPET = re.compile(r'^--8<-- "([^":]+)(?::([\w-]+))?"$', re.M)


def _gen_docs() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "gen_docs", ROOT / "scripts" / "gen_docs.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _nav_pages(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, list):
        return [page for item in node for page in _nav_pages(item)]
    if isinstance(node, dict):
        return [page for value in node.values() for page in _nav_pages(value)]
    return []


@pytest.fixture(scope="module")
def mkdocs() -> dict[str, Any]:
    return dict(yaml.safe_load((ROOT / "mkdocs.yml").read_text(encoding="utf-8")))


def test_generated_reference_pages_are_current() -> None:
    pytest.importorskip("fastapi")
    for path, text in _gen_docs().pages().items():
        assert path.read_text(encoding="utf-8") == text, (
            f"{path.name} is stale: run python scripts/gen_docs.py"
        )


def test_every_nav_page_exists(mkdocs: dict[str, Any]) -> None:
    pages = _nav_pages(mkdocs["nav"])
    assert "migration-2.0.md" in pages and "reference/cli.md" in pages
    missing = [page for page in pages if not (DOCS / page).is_file()]
    assert not missing, missing


def test_every_snippet_points_at_a_real_section() -> None:
    included = 0
    for page in DOCS.rglob("*.md"):
        for source, section in SNIPPET.findall(page.read_text(encoding="utf-8")):
            text = (ROOT / source).read_text(encoding="utf-8")
            included += 1
            if section:
                assert f"--8<-- [start:{section}]" in text, (page.name, section)
                assert f"--8<-- [end:{section}]" in text, (page.name, section)
    assert included >= 20


def test_readme_sections_are_balanced() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    starts = re.findall(r"--8<-- \[start:([\w-]+)\]", readme)
    ends = re.findall(r"--8<-- \[end:([\w-]+)\]", readme)
    assert starts == ends
    assert len(set(starts)) == len(starts)


def test_the_cli_reference_lists_every_command() -> None:
    import typer

    from trustmesh.cli.main import app

    reference = (DOCS / "reference" / "cli.md").read_text(encoding="utf-8")
    for name in typer.main.get_command(app).commands:  # type: ignore[attr-defined]
        assert f"`trustmesh {name}`" in reference, name
