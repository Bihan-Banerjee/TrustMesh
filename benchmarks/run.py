"""TrustMesh performance benchmarks.

Two benchmarks, both producing JSON and (if matplotlib is installed) a chart:

1. matcher: the native Rust matcher versus the pure-Python reference over many
   wildcard-match operations, reporting throughput and speedup. This is the
   clearest demonstration of the native core's value.
2. scale: graph construction and full analysis time as a function of identity
   count, using the synthetic org generator.

Usage:
    python benchmarks/run.py --quick
    python benchmarks/run.py --sizes 1000,5000,10000,50000
    python benchmarks/run.py --matcher-ops 2000000

Results are written to benchmarks/results.json; charts to benchmarks/*.png.
"""

from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path
from typing import Any

from trustmesh.ingest.generator import generate_environment
from trustmesh.policy import matching
from trustmesh.reach import analyze

HERE = Path(__file__).resolve().parent


def bench_matcher(ops: int) -> dict[str, Any]:
    rng = random.Random(7)
    patterns = ["s3:*", "iam:Get*", "arn:aws:s3:::bucket-*", "*", "iam:PassRole"]
    texts = [
        "s3:GetObject",
        "iam:PassRole",
        "arn:aws:s3:::bucket-42",
        "lambda:CreateFunction",
    ]
    pairs = [(rng.choice(patterns), rng.choice(texts)) for _ in range(ops)]

    py_time = _time_matcher(pairs, matching.py_wildcard_match)
    result: dict[str, Any] = {
        "ops": ops,
        "python_seconds": round(py_time, 4),
        "python_ops_per_sec": int(ops / py_time) if py_time else None,
    }
    if matching.HAVE_NATIVE and matching._core is not None:
        native_time = _time_matcher(pairs, matching._core.wildcard_match)
        result["native_seconds"] = round(native_time, 4)
        result["native_ops_per_sec"] = int(ops / native_time) if native_time else None
        result["speedup"] = round(py_time / native_time, 2) if native_time else None
    else:
        result["native_seconds"] = None
        result["speedup"] = None
    return result


def _time_matcher(pairs: list[tuple[str, str]], fn: Any) -> float:
    start = time.perf_counter()
    for pattern, text in pairs:
        fn(pattern, text, True)
    return time.perf_counter() - start


def bench_scale(sizes: list[int]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for size in sizes:
        env = generate_environment(size, seed=1)
        t0 = time.perf_counter()
        result = analyze(env)
        elapsed = time.perf_counter() - t0
        rows.append(
            {
                "identities": size,
                "analyze_seconds": round(elapsed, 3),
                "escalation_paths": len(result.escalation_paths),
                "sensitive_access": len(result.sensitive_access),
            }
        )
        print(
            f"  n={size:>7} analyze={elapsed:6.2f}s paths={len(result.escalation_paths)}",
            flush=True,
        )
    return rows


def _maybe_chart_matcher(result: dict[str, Any]) -> None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    if result.get("native_ops_per_sec") is None:
        return
    labels = ["Python reference", "Native Rust core"]
    values = [result["python_ops_per_sec"], result["native_ops_per_sec"]]
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar(labels, values, color=["#8899aa", "#3366cc"])
    ax.set_ylabel("wildcard matches per second")
    ax.set_title(f"Matcher throughput (speedup {result.get('speedup')}x)")
    fig.tight_layout()
    fig.savefig(HERE / "matcher.png", dpi=120)
    plt.close(fig)


def _maybe_chart_scale(rows: list[dict[str, Any]]) -> None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    if not rows:
        return
    xs = [r["identities"] for r in rows]
    ys = [r["analyze_seconds"] for r in rows]
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot(xs, ys, marker="o", color="#3366cc")
    ax.set_xlabel("identities")
    ax.set_ylabel("analysis time (seconds)")
    ax.set_title("Analysis time vs environment size")
    ax.grid(True, alpha=0.3)
    fig.tight_layout()
    fig.savefig(HERE / "scale.png", dpi=120)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="TrustMesh benchmarks")
    parser.add_argument("--sizes", default="1000,5000,10000")
    parser.add_argument("--matcher-ops", type=int, default=1_000_000)
    parser.add_argument("--quick", action="store_true", help="small, fast run")
    args = parser.parse_args()

    if args.quick:
        sizes = [500, 1000]
        matcher_ops = 200_000
    else:
        sizes = [int(s) for s in args.sizes.split(",") if s]
        matcher_ops = args.matcher_ops

    print(f"matcher backend: {matching.backend_name()}")
    print("benchmarking matcher...")
    matcher_result = bench_matcher(matcher_ops)
    print(f"  {matcher_result}")

    print("benchmarking scale...")
    scale_rows = bench_scale(sizes)

    results = {"matcher": matcher_result, "scale": scale_rows}
    (HERE / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    _maybe_chart_matcher(matcher_result)
    _maybe_chart_scale(scale_rows)
    print(f"wrote {HERE / 'results.json'}")


if __name__ == "__main__":
    main()
