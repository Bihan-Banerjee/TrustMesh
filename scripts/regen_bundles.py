"""Regenerate the offline frontend bundles.

The frontend ships static JSON bundles so the console renders with no backend:

- ``frontend/public/sample.json``: the starter-org analysis report;
- ``frontend/public/usage.json``: the same report with the starter-org CloudTrail
  sample (``scenarios/starter-org/cloudtrail.json``) applied, for the usage overlay;
- ``frontend/public/federated.json``: the EKS + IRSA federated report
  (``scenarios/eks-irsa-escalation``), for the cross-cloud styling;
- ``frontend/public/timeline.json``: the starter-org attack-surface history.

All are produced by the same code paths the API serves, so the offline demo and
the live API stay identical. Run this after any change that alters the report
shape:

    python scripts/regen_bundles.py
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from trustmesh.formats.export import report_from_files
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.reporting import build_report
from trustmesh.snapshots import HISTORIES, build_timeline
from trustmesh.usage.cloudtrail import build_index, records_from_paths

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_DIR = ROOT / "frontend" / "public"
SCENARIOS = ROOT / "scenarios"
SCENARIO = "starter-org"


def _write(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {path}")


def bundles() -> dict[str, object]:
    """Every offline bundle, by file name (the test suite checks they are current)."""

    env = build_starter_org()
    trail = SCENARIOS / SCENARIO / "cloudtrail.json"
    usage = build_index(records_from_paths([trail]), env=env, source=trail.name)
    eks = SCENARIOS / "eks-irsa-escalation"
    history = HISTORIES[SCENARIO]()
    points = [asdict(point) for point in build_timeline(history)]
    return {
        "sample.json": build_report(env),
        "usage.json": build_report(env, usage=usage),
        "federated.json": report_from_files([eks / "aws.json", eks / "k8s.json"]),
        "timeline.json": {"scenario": SCENARIO, "points": points},
    }


def main() -> None:
    for name, payload in bundles().items():
        _write(PUBLIC_DIR / name, payload)


if __name__ == "__main__":
    main()
