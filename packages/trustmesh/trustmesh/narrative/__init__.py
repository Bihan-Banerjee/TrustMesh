"""Deterministic explanation of findings, and the optional LLM report layer."""

from __future__ import annotations

from trustmesh.narrative.explain import narrate_path
from trustmesh.narrative.llm import (
    build_grounded_facts,
    generate_stakeholder_report,
)

__all__ = [
    "build_grounded_facts",
    "generate_stakeholder_report",
    "narrate_path",
]
