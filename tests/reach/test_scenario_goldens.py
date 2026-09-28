"""Golden regression across the whole CTF scenario library.

Every built-in scenario has a pinned expected-paths.json and expected-findings.json
generated from its verified output. Analyzing the scenario must reproduce them
exactly, so the library doubles as the engine's regression suite: a change that
alters detection on any scenario fails here.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from trustmesh.ingest.scenarios import BUILDERS
from trustmesh.reach import analyze
from trustmesh.reach.report import result_to_dict, scored_findings_to_dict
from trustmesh.risk import score_environment

SCENARIOS_DIR = Path(__file__).resolve().parents[2] / "scenarios"


@pytest.mark.parametrize("name", sorted(BUILDERS))
def test_scenario_paths_match_golden(name: str) -> None:
    env = BUILDERS[name]()
    actual = result_to_dict(analyze(env))
    expected = json.loads(
        (SCENARIOS_DIR / name / "expected-paths.json").read_text("utf-8")
    )
    assert actual == expected


@pytest.mark.parametrize("name", sorted(BUILDERS))
def test_scenario_findings_match_golden(name: str) -> None:
    env = BUILDERS[name]()
    _, scored = score_environment(env)
    actual = scored_findings_to_dict(name, scored)
    expected = json.loads(
        (SCENARIOS_DIR / name / "expected-findings.json").read_text("utf-8")
    )
    assert actual == expected


@pytest.mark.parametrize("name", sorted(BUILDERS))
def test_every_scenario_has_a_finding(name: str) -> None:
    env = BUILDERS[name]()
    result = analyze(env)
    assert result.escalation_paths, f"{name} should contain at least one escalation"
