"""Compare a benchmark run against the stored baseline and fail on regressions.

Usage:
    python benchmarks/run.py --quick
    python benchmarks/compare.py                       # results.json vs baseline-quick.json
    python benchmarks/compare.py --tolerance 0.25      # looser, e.g. on a noisy CI runner
    python benchmarks/compare.py --update              # accept results.json as the new baseline
    python benchmarks/compare.py --correctness-only    # CI: other hardware, skip timings

Two kinds of checks:

* Correctness: the number of escalation paths and sensitive-access findings at each
  size must equal the baseline exactly. A change here is a behaviour change and must
  be explained in CHANGELOG.md (then re-baselined with --update).
* Performance: each timing may be at most ``tolerance`` (default 15%) slower and
  each throughput at most ``tolerance`` lower. Timings below ``--min-seconds`` are
  too noisy to judge and are reported but never fail the check.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Check:
    name: str
    baseline: float
    current: float
    higher_is_better: bool

    def change(self) -> float:
        if self.baseline == 0:
            return 0.0
        return (self.current - self.baseline) / self.baseline

    def regressed(self, tolerance: float, min_seconds: float) -> bool:
        if self.higher_is_better:
            return self.current < self.baseline * (1 - tolerance)
        if max(self.baseline, self.current) < min_seconds:
            return False
        return self.current > self.baseline * (1 + tolerance)


def _by_size(rows: list[dict[str, Any]]) -> dict[int, dict[str, Any]]:
    return {int(row["identities"]): row for row in rows}


def collect(
    baseline: dict[str, Any], current: dict[str, Any]
) -> tuple[list[Check], list[str]]:
    """Return the performance checks and a list of correctness mismatches."""

    checks: list[Check] = []
    mismatches: list[str] = []

    bm, cm = baseline.get("matcher", {}), current.get("matcher", {})
    for key in ("python_ops_per_sec", "native_ops_per_sec"):
        if bm.get(key) and cm.get(key):
            checks.append(Check(f"matcher.{key}", bm[key], cm[key], True))

    bc, cc = baseline.get("catalog", {}), current.get("catalog", {})
    for key in ("load_seconds", "not_action_python_seconds", "not_action_native_seconds"):
        if bc.get(key) and cc.get(key):
            checks.append(Check(f"catalog.{key}", bc[key], cc[key], False))

    br, cr = baseline.get("render", {}), current.get("render", {})
    for key in ("braille_fps", "halfblock_fps", "kitty_fps"):
        if br.get(key) and cr.get(key):
            checks.append(Check(f"render.{key}", br[key], cr[key], True))
    if br.get("layout_seconds") and cr.get("layout_seconds"):
        checks.append(
            Check(
                "render.layout_seconds", br["layout_seconds"], cr["layout_seconds"], False
            )
        )

    for section, timing_keys in (
        ("scale", ("python_seconds", "native_seconds")),
        ("whatif", ("full_seconds", "incremental_seconds")),
    ):
        base_rows = _by_size(baseline.get(section, []))
        cur_rows = _by_size(current.get(section, []))
        for size in sorted(base_rows.keys() & cur_rows.keys()):
            b, c = base_rows[size], cur_rows[size]
            for key in timing_keys:
                if b.get(key) is not None and c.get(key) is not None:
                    checks.append(
                        Check(f"{section}[{size}].{key}", b[key], c[key], False)
                    )
            for key in ("escalation_paths", "sensitive_access"):
                if key in b and b.get(key) != c.get(key):
                    mismatches.append(
                        f"{section}[{size}].{key}: baseline {b.get(key)} != current {c.get(key)}"
                    )
    return checks, mismatches


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark regression check")
    parser.add_argument("--baseline", type=Path, default=HERE / "baseline-quick.json")
    parser.add_argument("--current", type=Path, default=HERE / "results.json")
    parser.add_argument("--tolerance", type=float, default=0.15)
    parser.add_argument("--min-seconds", type=float, default=0.3)
    parser.add_argument(
        "--correctness-only",
        action="store_true",
        help="only compare finding counts (timings are hardware-specific)",
    )
    parser.add_argument(
        "--update", action="store_true", help="copy current over the baseline and exit"
    )
    args = parser.parse_args(argv)

    if args.update:
        shutil.copyfile(args.current, args.baseline)
        print(f"baseline updated: {args.baseline}")
        return 0

    baseline = json.loads(args.baseline.read_text("utf-8"))
    current = json.loads(args.current.read_text("utf-8"))
    checks, mismatches = collect(baseline, current)

    failed = False
    print(f"{'metric':45} {'baseline':>12} {'current':>12} {'change':>8}  status")
    for check in checks:
        bad = not args.correctness_only and check.regressed(
            args.tolerance, args.min_seconds
        )
        failed |= bad
        print(
            f"{check.name:45} {check.baseline:>12.4g} {check.current:>12.4g} "
            f"{check.change():>+8.1%}  {'REGRESSED' if bad else 'ok'}"
        )
    for line in mismatches:
        print(f"CORRECTNESS CHANGED: {line}")
    if mismatches:
        failed = True
    if not checks:
        print("no comparable metrics found", file=sys.stderr)
        return 2
    print("FAIL" if failed else "PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
