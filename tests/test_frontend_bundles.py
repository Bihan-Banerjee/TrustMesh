"""The console's offline bundles match what the report code produces today.

If this fails after a change to the report shape, run
``python scripts/regen_bundles.py`` and commit the refreshed bundles.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ROOT / "frontend" / "public"


def _regen() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "regen_bundles", ROOT / "scripts" / "regen_bundles.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def bundles() -> dict[str, Any]:
    return dict(_regen().bundles())


@pytest.mark.parametrize(
    "name", ["sample.json", "usage.json", "federated.json", "timeline.json"]
)
def test_bundle_is_current(bundles: dict[str, Any], name: str) -> None:
    committed = json.loads((PUBLIC / name).read_text(encoding="utf-8"))
    fresh = json.loads(json.dumps(bundles[name]))
    assert committed == fresh, f"{name} is stale: run python scripts/regen_bundles.py"


def test_bundles_show_what_the_console_styles(bundles: dict[str, Any]) -> None:
    usage = bundles["usage.json"]
    statuses = {e["attributes"].get("usage") for e in usage["graph"]["edges"]}
    assert {"exercised", "unused"} <= statuses
    assert usage["usage"]["events"] > 0
    federated = bundles["federated.json"]
    assert {n["attributes"].get("cloud") for n in federated["graph"]["nodes"]} == {
        "aws",
        "k8s",
    }
    assert any(e["attributes"].get("bridge") for e in federated["graph"]["edges"])
    for name in ("sample.json", "usage.json", "federated.json"):
        assert bundles[name]["compliance"], name
