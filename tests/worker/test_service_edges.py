"""Worker paths that run in a child process, on signals, or only on failures.

Coverage does not follow the spawned job children, so their entry point runs
in-process here with the process-level calls (signals, exit) replaced.
"""

from __future__ import annotations

import multiprocessing
import os
import socket
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from types import SimpleNamespace
from typing import Any

import pytest

from tests.worker.support import fast_config
from trustmesh.store import Database, create_run
from trustmesh.worker import service
from trustmesh.worker.queue import JobMessage, RedisJobQueue
from trustmesh.worker.runner import JobOutcome, JobResult
from trustmesh.worker.service import Worker


def _message(run_id: str = "run-1") -> JobMessage:
    return JobMessage(
        run_id=run_id, environment_id="starter-org", kind="analyze", message_id="1-0"
    )


def test_the_default_worker_name_is_host_and_pid() -> None:
    assert service.default_worker_name() == f"{socket.gethostname()}-{os.getpid()}"


def test_exit_with_parent_only_watches_inside_a_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(multiprocessing, "parent_process", lambda: None)
    service._exit_with_parent()  # the worker itself: nothing to watch

    exited = threading.Event()
    codes: list[int] = []

    def fake_exit(code: int) -> None:
        codes.append(code)
        exited.set()

    monkeypatch.setattr(
        multiprocessing, "parent_process", lambda: SimpleNamespace(join=lambda: None)
    )
    monkeypatch.setattr(os, "_exit", fake_exit)
    service._exit_with_parent()
    assert exited.wait(5)
    assert codes == [70]


@pytest.mark.parametrize("logging_breaks", [False, True])
def test_the_child_entry_point_reports_on_its_pipe(
    monkeypatch: pytest.MonkeyPatch, logging_breaks: bool
) -> None:
    ignored: list[tuple[int, Any]] = []
    monkeypatch.setattr(
        service,
        "signal",
        SimpleNamespace(
            SIGINT=2, SIG_IGN="ignore", signal=lambda s, h: ignored.append((s, h))
        ),
    )
    monkeypatch.setattr(service, "_exit_with_parent", lambda: None)
    import trustmesh.obs.logging as obs_logging

    def configure(level: str) -> None:
        if logging_breaks:
            raise RuntimeError("no logging today")

    monkeypatch.setattr(obs_logging, "configure_logging", configure)

    def execute(*args: Any) -> JobResult:
        if logging_breaks:
            raise ConnectionError("database went away")
        return JobResult(JobOutcome.COMPLETED)

    monkeypatch.setattr(service, "execute_job", execute)
    receiver, sender = multiprocessing.Pipe(duplex=False)
    service._child_main("sqlite://", "run-1", "starter-org", "analyze", 1, sender)
    assert ignored == [(2, "ignore")]
    expected = (
        ("retry", "ConnectionError: database went away")
        if logging_breaks
        else ("completed", None)
    )
    assert receiver.recv() == expected
    receiver.close()


def test_terminate_kills_a_child_that_ignores_the_request() -> None:
    calls: list[str] = []
    process = SimpleNamespace(
        terminate=lambda: calls.append("terminate"),
        join=lambda timeout: calls.append("join"),
        is_alive=lambda: True,
        kill=lambda: calls.append("kill"),
    )
    service._terminate(process)  # type: ignore[arg-type]
    assert calls == ["terminate", "join", "kill", "join"]


def test_a_child_that_dies_without_reporting_is_retried(
    db: Database, queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Silent:
        exitcode = 3

        def __init__(self, **_: Any) -> None:
            pass

        def start(self) -> None:
            pass

        def is_alive(self) -> bool:
            return False

        def join(self, timeout: float | None = None) -> None:
            pass

    real = multiprocessing.get_context("spawn")
    monkeypatch.setattr(
        service.multiprocessing,
        "get_context",
        lambda method: SimpleNamespace(Pipe=real.Pipe, Process=Silent),
    )
    worker = Worker(db, queue, fast_config(isolation="process"))
    result = worker._execute_in_process(_message(), 1)
    assert result == JobResult(
        JobOutcome.RETRY, "job process exited with code 3 before reporting a result"
    )


def test_a_job_thread_that_raises_is_retried(
    db: Database, queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*args: Any) -> JobResult:
        raise OSError("disk full")

    monkeypatch.setattr(service, "execute_job", explode)
    worker = Worker(db, queue, fast_config())
    assert worker._execute_in_thread(_message(), 1) == JobResult(
        JobOutcome.RETRY, "OSError: disk full"
    )


def test_fetch_waits_no_longer_than_the_next_retry(
    db: Database, queue: RedisJobQueue
) -> None:
    queue.schedule(_message(), 0.05)
    worker = Worker(db, queue, fast_config(block_ms=60_000))
    assert worker._fetch(burst=False) == []


def test_fetch_skips_the_read_when_reclaimed_jobs_fill_every_slot(
    db: Database, queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    worker = Worker(db, queue, fast_config())
    free = worker._free_slots()
    stale = [
        JobMessage(
            run_id=f"run-{i}",
            environment_id="starter-org",
            kind="analyze",
            message_id=f"{i}-0",
        )
        for i in range(free)
    ]
    monkeypatch.setattr(queue, "reclaim", lambda *args: list(stale))

    def no_read(*args: Any) -> list[JobMessage]:
        raise AssertionError("read must not run when reclaim filled the slots")

    monkeypatch.setattr(queue, "read", no_read)
    assert worker._fetch(burst=False) == stale


def test_a_handler_error_is_logged_and_left_for_redelivery(
    db: Database, queue: RedisJobQueue
) -> None:
    worker = Worker(db, queue, fast_config())
    future: Future[None] = Future()
    future.set_exception(RuntimeError("handler bug"))
    worker._done(_message(), future)
    assert worker._wake.is_set()


def test_a_retry_the_worker_no_longer_owns_is_not_scheduled(
    db: Database, queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    create_run(db, "run-1", "starter-org", kind="analyze")
    monkeypatch.setattr(service, "release_run", lambda *args: False)
    worker = Worker(db, queue, fast_config())
    worker._settle(_message(), 1, JobResult(JobOutcome.RETRY, "flaky"))
    assert queue.stats().delayed == 0
    assert worker.summary.counts == {"retried": 1}


def test_heartbeat_errors_are_logged_and_the_loop_goes_on(
    db: Database, queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    worker = Worker(db, queue, fast_config(visibility_timeout=0.1))

    def beat() -> None:
        worker._finished.set()
        raise ConnectionError("redis is down")

    monkeypatch.setattr(worker, "_heartbeat_once", beat)
    worker._heartbeat_loop()


def test_shutdown_survives_a_failed_unregister(
    db: Database, queue: RedisJobQueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(name: str) -> None:
        raise ConnectionError("redis is down")

    monkeypatch.setattr(queue, "unregister_worker", refuse)
    worker = Worker(db, queue, fast_config())
    worker._shutdown(ThreadPoolExecutor(max_workers=1))
    assert worker._finished.is_set()


def test_signal_handlers_are_main_thread_only(db: Database, queue: RedisJobQueue) -> None:
    worker = Worker(db, queue, fast_config())
    box: list[dict[int, Any]] = []
    thread = threading.Thread(target=lambda: box.append(worker._install_signals()))
    thread.start()
    thread.join()
    assert box == [{}]


@pytest.mark.parametrize("has_sigbreak", [False, True])
def test_the_first_signal_stops_and_the_second_abandons(
    db: Database,
    queue: RedisJobQueue,
    monkeypatch: pytest.MonkeyPatch,
    has_sigbreak: bool,
) -> None:
    installed: dict[int, Any] = {}

    def install(sig: int, handler: Any) -> str:
        installed[sig] = handler
        return f"previous-{sig}"

    names: dict[str, Any] = {"SIGINT": 2, "SIGTERM": 15, "signal": install}
    if has_sigbreak:
        names["SIGBREAK"] = 21
    monkeypatch.setattr(service, "signal", SimpleNamespace(**names))
    worker = Worker(db, queue, fast_config())
    previous = worker._install_signals()
    assert (
        sorted(previous)
        == sorted(installed)
        == ([2, 15, 21] if has_sigbreak else [2, 15])
    )
    installed[2](2, None)
    assert worker._stop.is_set() and not worker._abandon.is_set()
    installed[15](15, None)
    assert worker._abandon.is_set()
