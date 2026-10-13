"""Regenerate the offline frontend bundles.

The frontend ships two static JSON bundles so the console renders with no
backend: ``frontend/public/sample.json`` (a full analysis report) and
``frontend/public/timeline.json`` (the starter-org attack-surface history). Both
are produced by the same code paths the API serves, so the offline demo and the
live API stay identical. Run this after any change that alters the report shape:

    python scripts/regen_bundles.py
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.reporting import build_report
from trustmesh.snapshots import HISTORIES, build_timeline

PUBLIC_DIR = Path(__file__).resolve().parents[1] / "frontend" / "public"
SCENARIO = "starter-org"


def _write(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {path}")


def main() -> None:
    _write(PUBLIC_DIR / "sample.json", build_report(build_starter_org()))

    history = HISTORIES[SCENARIO]()
    points = [asdict(point) for point in build_timeline(history)]
    _write(PUBLIC_DIR / "timeline.json", {"scenario": SCENARIO, "points": points})


if __name__ == "__main__":
    main()
