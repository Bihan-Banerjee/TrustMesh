"""Smoke test that the benchmark harness runs and produces sane numbers."""

from __future__ import annotations

from benchmarks.run import bench_matcher, bench_scale, bench_whatif


def test_matcher_benchmark_runs() -> None:
    result = bench_matcher(5000)
    assert result["ops"] == 5000
    assert result["python_ops_per_sec"] is not None
    # When the native core is present, it should be present in the result too.
    assert "native_seconds" in result


def test_scale_benchmark_runs() -> None:
    rows = bench_scale([100, 200])
    assert [r["identities"] for r in rows] == [100, 200]
    assert all(r["python_seconds"] >= 0 for r in rows)
    assert all(r["escalation_paths"] >= 1 for r in rows)


def test_whatif_benchmark_runs() -> None:
    rows = bench_whatif([100, 200])
    # Each row compares full versus incremental what-if time for one edit.
    assert all(r["incremental_seconds"] >= 0 for r in rows)
    assert all(r["full_seconds"] >= 0 for r in rows)
