"""Regenerate trustmesh/data/actions.json from AWS's Service Authorization Reference.

Usage:
    python scripts/build_catalog.py            # rewrite the bundled catalog
    python scripts/build_catalog.py --check    # exit 1 if the catalog is out of date

Prints the actions added and removed. The escalation annotations
(escalation_annotations.json) are curated by hand and never touched here.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "trustmesh"))

from trustmesh.policy.catalog_build import (  # noqa: E402
    build_catalog,
    diff_summary,
    dump_catalog,
)

TARGET = ROOT / "packages" / "trustmesh" / "trustmesh" / "data" / "actions.json"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check", action="store_true", help="only report; exit 1 if stale"
    )
    parser.add_argument("--out", type=Path, default=TARGET)
    args = parser.parse_args()

    old = json.loads(TARGET.read_text("utf-8"))
    new = build_catalog()
    changes = diff_summary(old, new)
    same_content = {k: v for k, v in old.items() if k != "generated"} == {
        k: v for k, v in new.items() if k != "generated"
    }
    print(f"{len(changes['added'])} action(s) added, {len(changes['removed'])} removed")
    for action in changes["added"][:50]:
        print(f"  + {action}")
    for action in changes["removed"][:50]:
        print(f"  - {action}")
    if args.check:
        return 0 if same_content else 1
    if same_content:
        print("catalog unchanged")
        return 0
    args.out.write_text(dump_catalog(new), encoding="utf-8", newline="\n")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
