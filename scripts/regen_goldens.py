"""Regenerate the pinned golden files for every built-in scenario.

The golden regression tests (``tests/reach/test_scenario_goldens.py`` and
``tests/reach/test_golden.py``) pin each scenario's analysis output so that any
change to escalation detection fails CI until the golden is regenerated on
purpose. Run this script to regenerate them after a deliberate, reviewed change:

    python scripts/regen_goldens.py

It rewrites ``scenarios/<name>/expected-paths.json`` and
``scenarios/<name>/expected-findings.json`` from the current engine output.
"""

from __future__ import annotations

import json
from pathlib import Path

from trustmesh.ingest.scenarios import BUILDERS
from trustmesh.reach import analyze
from trustmesh.reach.report import result_to_dict, scored_findings_to_dict
from trustmesh.risk import score_environment

SCENARIOS_DIR = Path(__file__).resolve().parents[1] / "scenarios"


def _write(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {path}")


def main() -> None:
    for name in sorted(BUILDERS):
        env = BUILDERS[name]()
        scenario_dir = SCENARIOS_DIR / name
        scenario_dir.mkdir(parents=True, exist_ok=True)
        _write(scenario_dir / "expected-paths.json", result_to_dict(analyze(env)))
        _, scored = score_environment(env)
        _write(
            scenario_dir / "expected-findings.json",
            scored_findings_to_dict(name, scored),
        )
    _federated_golden()


FEDERATED = "eks-irsa-escalation"


def _federated_golden() -> None:
    """The cross-cloud scenario: AWS plus a cluster, joined by federation."""

    from trustmesh.federate import federate

    scenario_dir = SCENARIOS_DIR / FEDERATED
    exports = [
        json.loads((scenario_dir / name).read_text(encoding="utf-8"))
        for name in ("aws.json", "k8s.json")
    ]
    analysis = federate(exports)
    _write(scenario_dir / "expected-paths.json", result_to_dict(analysis.result))
    _write(
        scenario_dir / "expected-findings.json",
        scored_findings_to_dict(FEDERATED, analysis.score()),
    )


if __name__ == "__main__":
    main()
