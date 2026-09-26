"""Golden regression: analysis output must match the pinned expected paths.

The golden file (``scenarios/starter-org/expected-paths.json``) is the verified
ground truth for the demo scenario. If a change alters the findings, this test
fails and the golden must be regenerated deliberately, which keeps escalation
detection honest as the engine evolves.
"""

from __future__ import annotations

import json
from pathlib import Path

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.reach import analyze
from trustmesh.reach.report import result_to_dict

GOLDEN = (
    Path(__file__).resolve().parents[2]
    / "scenarios"
    / "starter-org"
    / "expected-paths.json"
)


def test_starter_org_matches_golden() -> None:
    result = analyze(build_starter_org())
    actual = result_to_dict(result)
    expected = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert actual == expected
