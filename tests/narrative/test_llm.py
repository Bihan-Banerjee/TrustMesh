"""Tests for the stakeholder report layer.

The default path is deterministic and offline. The LLM path is opt-in and, when
the SDK or credentials are unavailable, falls back to the same deterministic
template, so these tests never make a network call.
"""

from __future__ import annotations

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.narrative import build_grounded_facts, generate_stakeholder_report
from trustmesh.reporting import build_report


def test_template_report_is_grounded() -> None:
    report = build_report(build_starter_org())
    text = generate_stakeholder_report(report, use_llm=False)
    assert "# Privilege-escalation summary" in text
    assert "critical" in text.lower()
    # The measured remediation figure must appear.
    assert "100" in text


def test_grounded_facts_only_contain_findings() -> None:
    report = build_report(build_starter_org())
    facts = build_grounded_facts(report)
    assert "Findings:" in facts
    assert "Remediation:" in facts
    # Every finding narrative is represented.
    for finding in report["findings"]:
        assert finding["narrative"] in facts


def test_llm_flag_falls_back_without_sdk() -> None:
    # The anthropic SDK is not a hard dependency; use_llm must degrade cleanly to
    # the deterministic template rather than raising.
    report = build_report(build_starter_org())
    text = generate_stakeholder_report(report, use_llm=True)
    assert "Privilege-escalation summary" in text
