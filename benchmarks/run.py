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

from trustmesh.graph.builder import build_graph
from trustmesh.ingest.generator import generate_environment
from trustmesh.policy import matching
from trustmesh.reach import analyze
from trustmesh.remediate import recommend, simulate
from trustmesh.risk import score_environment

HERE = Path(__file__).resolve().parent


def _force_python_matcher() -> tuple[Any, Any]:
    """Swap in the pure-Python matcher, returning the state to restore."""

    saved = (matching._wildcard_match, matching._expand_matches)
    matching._wildcard_match = matching.py_wildcard_match
    matching._expand_matches = matching.py_expand_matches
    return saved


def _restore_matcher(saved: tuple[Any, Any]) -> None:
    matching._wildcard_match, matching._expand_matches = saved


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
    """Analysis time vs size, native core versus the pure-Python fallback."""

    rows: list[dict[str, Any]] = []
    for size in sizes:
        env = generate_environment(size, seed=1)

        native_seconds: float | None = None
        if matching.HAVE_NATIVE:
            t0 = time.perf_counter()
            result = analyze(env)
            native_seconds = round(time.perf_counter() - t0, 3)

        saved = _force_python_matcher()
        try:
            t0 = time.perf_counter()
            result = analyze(env)
            python_seconds = round(time.perf_counter() - t0, 3)
        finally:
            _restore_matcher(saved)

        speedup = round(python_seconds / native_seconds, 2) if native_seconds else None
        rows.append(
            {
                "identities": size,
                "python_seconds": python_seconds,
                "native_seconds": native_seconds,
                "speedup": speedup,
                "escalation_paths": len(result.escalation_paths),
                "sensitive_access": len(result.sensitive_access),
            }
        )
        native_str = f"{native_seconds:6.2f}s" if native_seconds is not None else "   n/a"
        print(
            f"  n={size:>7} native={native_str} python={python_seconds:6.2f}s "
            f"paths={len(result.escalation_paths)}",
            flush=True,
        )
    return rows


def bench_whatif(sizes: list[int]) -> list[dict[str, Any]]:
    """What-if cost: full re-analysis versus incremental rebuild for one edit."""

    rows: list[dict[str, Any]] = []
    for size in sizes:
        env = generate_environment(size, seed=1)
        baseline_graph = build_graph(env)
        baseline = analyze(env)
        _, scored = score_environment(env)
        recommendations = recommend(env, scored)
        if not recommendations:
            continue
        edit = recommendations[0].edit

        t0 = time.perf_counter()
        simulate(env, [edit], baseline=baseline)
        full_seconds = round(time.perf_counter() - t0, 4)

        t0 = time.perf_counter()
        simulate(env, [edit], baseline=baseline, baseline_graph=baseline_graph)
        incremental_seconds = round(time.perf_counter() - t0, 4)

        speedup = (
            round(full_seconds / incremental_seconds, 2) if incremental_seconds else None
        )
        rows.append(
            {
                "identities": size,
                "full_seconds": full_seconds,
                "incremental_seconds": incremental_seconds,
                "speedup": speedup,
            }
        )
        print(
            f"  n={size:>7} full={full_seconds:7.3f}s "
            f"incremental={incremental_seconds:7.3f}s speedup={speedup}x",
            flush=True,
        )
    return rows


def bench_catalog(repeats: int = 5) -> dict[str, Any]:
    """Load the full action catalog and expand NotAction over all of it."""

    from trustmesh.policy import catalog as catalog_module

    catalog_module.load_catalog.cache_clear()
    start = time.perf_counter()
    catalog = catalog_module.load_catalog()
    load_seconds = time.perf_counter() - start
    patterns = ["iam:*", "s3:Get*", "ec2:Describe*", "kms:*"]

    def expand() -> float:
        best = float("inf")
        for _ in range(repeats):
            t0 = time.perf_counter()
            catalog.expand_not_action(patterns)
            best = min(best, time.perf_counter() - t0)
        return best

    result: dict[str, Any] = {
        "actions": len(catalog.all_actions),
        "load_seconds": round(load_seconds, 4),
    }
    saved = _force_python_matcher()
    try:
        result["not_action_python_seconds"] = round(expand(), 4)
    finally:
        _restore_matcher(saved)
    if matching.backend_name().startswith("native"):
        result["not_action_native_seconds"] = round(expand(), 4)
    return result


def bench_render(identities: int = 500, frames: int = 30) -> dict[str, Any] | None:
    """Terminal 3D rendering: layout time and frames per second at 160x50 cells.

    The Phase 5 target is 30 fps or better for about 500 nodes in braille. Skipped
    when numpy (the ``tui`` extra) is not installed.
    """

    try:
        from trustmesh.render3d.layout import layout_scene
        from trustmesh.render3d.scene import build_scene, highlight_paths
        from trustmesh.render3d.view import View
    except ImportError:
        return None
    from trustmesh.graph import build_graph, to_graphology
    from trustmesh.reach.analyzer import analyze_graph

    env = generate_environment(identities, seed=0)
    graph = build_graph(env)
    scene = build_scene(to_graphology(graph), highlight_paths(analyze_graph(env, graph)))
    start = time.perf_counter()
    positions = layout_scene(scene, cache=None)
    layout_seconds = time.perf_counter() - start
    view = View(scene, positions)
    view.camera = view.framing()
    result: dict[str, Any] = {
        "nodes": scene.node_count,
        "edges": scene.edge_count,
        "layout_seconds": round(layout_seconds, 3),
    }
    for renderer in ("braille", "halfblock", "kitty"):
        times = []
        for i in range(frames):
            view.camera = view.camera.orbit(0.03)
            t = time.perf_counter()
            view.frame(renderer, 160, 50, time=i / 24)
            times.append(time.perf_counter() - t)
        median = sorted(times)[len(times) // 2]
        result[f"{renderer}_fps"] = round(1.0 / median, 1)
    return result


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
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot(
        xs,
        [r["python_seconds"] for r in rows],
        marker="o",
        color="#8899aa",
        label="Python reference",
    )
    if any(r.get("native_seconds") is not None for r in rows):
        ax.plot(
            xs,
            [r.get("native_seconds") for r in rows],
            marker="o",
            color="#3366cc",
            label="Native Rust core",
        )
    ax.set_xlabel("identities")
    ax.set_ylabel("analysis time (seconds)")
    ax.set_title("Analysis time vs environment size")
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(HERE / "scale.png", dpi=120)
    plt.close(fig)


def _maybe_chart_whatif(rows: list[dict[str, Any]]) -> None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    if not rows:
        return
    xs = [r["identities"] for r in rows]
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot(
        xs,
        [r["full_seconds"] for r in rows],
        marker="o",
        color="#cc5555",
        label="Full re-analysis",
    )
    ax.plot(
        xs,
        [r["incremental_seconds"] for r in rows],
        marker="o",
        color="#33aa66",
        label="Incremental rebuild",
    )
    ax.set_xlabel("identities")
    ax.set_ylabel("what-if time (seconds)")
    ax.set_title("What-if cost: full vs incremental")
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(HERE / "whatif.png", dpi=120)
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

    print("benchmarking what-if (full vs incremental)...")
    whatif_rows = bench_whatif(sizes)

    print("benchmarking the full action catalog...")
    catalog_result = bench_catalog()
    print(f"  {catalog_result}")

    print("benchmarking terminal rendering (500 identities, 160x50 cells)...")
    render_result = bench_render()
    print(f"  {render_result or 'skipped: numpy is not installed'}")

    results: dict[str, Any] = {
        "matcher": matcher_result,
        "scale": scale_rows,
        "whatif": whatif_rows,
        "catalog": catalog_result,
    }
    if render_result is not None:
        results["render"] = render_result
    (HERE / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    _maybe_chart_matcher(matcher_result)
    _maybe_chart_scale(scale_rows)
    _maybe_chart_whatif(whatif_rows)
    print(f"wrote {HERE / 'results.json'}")


if __name__ == "__main__":
    main()
