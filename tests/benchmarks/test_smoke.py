"""Smoke test that the benchmark harness runs and produces sane numbers."""

from __future__ import annotations

from benchmarks.run import bench_matcher, bench_scale


def test_matcher_benchmark_runs() -> None:
    result = bench_matcher(5000)
    assert result["ops"] == 5000
    assert result["python_ops_per_sec"] is not None
    # When the native core is present, it should be present in the result too.
    assert "native_seconds" in result


def test_scale_benchmark_runs() -> None:
    rows = bench_scale([100, 200])
    assert [r["identities"] for r in rows] == [100, 200]
    assert all(r["analyze_seconds"] >= 0 for r in rows)
    assert all(r["escalation_paths"] >= 1 for r in rows)
