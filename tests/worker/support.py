"""Helpers shared by the worker tests."""

from __future__ import annotations

from typing import Any

from trustmesh.worker.service import WorkerConfig


def fast_config(**overrides: Any) -> WorkerConfig:
    """A worker tuned for tests: threads, tiny waits, no periodic reaping."""

    values: dict[str, Any] = {
        "name": "w1",
        "concurrency": 2,
        "isolation": "thread",
        "job_timeout": 30.0,
        "max_attempts": 3,
        "retry_backoff": 0.01,
        "visibility_timeout": 5.0,
        "shutdown_grace": 5.0,
        "block_ms": 10,
        "reap_interval": 3600.0,
        "stats_interval": 0.0,
    }
    values.update(overrides)
    return WorkerConfig(**values)


def beat_until_parent_dies(heartbeat: str) -> None:
    """A stand-in job child: watches its parent and touches ``heartbeat`` forever."""

    import time
    from pathlib import Path

    from trustmesh.worker.service import _exit_with_parent

    _exit_with_parent()
    while True:
        Path(heartbeat).write_text(str(time.time()), encoding="utf-8")
        time.sleep(0.05)


def parent_with_child(heartbeat: str) -> None:
    """A stand-in worker: starts one watched child, then waits to be killed."""

    import multiprocessing
    import time

    child = multiprocessing.get_context("spawn").Process(
        target=beat_until_parent_dies, args=(heartbeat,)
    )
    child.start()
    time.sleep(120)
