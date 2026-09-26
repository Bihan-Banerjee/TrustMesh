"""Golden regression for scored findings, including the deterministic narratives.

The narrative is generated purely from each path's provenance, so it is stable
and can be pinned. If it changes, this test fails and the golden must be
regenerated deliberately.
"""

from __future__ import annotations

import json
from pathlib import Path

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.reach.report import scored_findings_to_dict
from trustmesh.risk import score_environment

GOLDEN = (
    Path(__file__).resolve().parents[2]
    / "scenarios"
    / "starter-org"
    / "expected-findings.json"
)


def test_scored_findings_match_golden() -> None:
    _, scored = score_environment(build_starter_org())
    actual = scored_findings_to_dict("starter-org", scored)
    expected = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert actual == expected


def test_narratives_cite_statement_sids() -> None:
    _, scored = score_environment(build_starter_org())
    self_escalation = next(
        s for s in scored if s.path.source_id.endswith("alice") and s.path.length == 1
    )
    assert "Sid SelfAttach" in self_escalation.narrative
    assert "administrative access" in self_escalation.narrative
