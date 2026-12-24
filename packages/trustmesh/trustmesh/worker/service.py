"""``trustmesh worker``: execute jobs from the Redis queue.

One worker process runs up to ``concurrency`` jobs at a time. For each job it:

1. **claims** the run in the database (duplicates and finished runs are dropped);
2. **executes** it in a child process (``isolation="process"``, the default),
   which is killed at the timeout, or in a thread (``isolation="thread"``),
   whose late result is discarded at the timeout but which cannot be stopped;
3. **settles** it: transient failures are retried with exponential backoff and
   jitter, a job that exhausts its attempts goes to the dead-letter stream, and
   the queue entry is acknowledged.

A heartbeat thread keeps the worker's running jobs claimed in Redis. If the
worker dies, its jobs go idle and another worker takes them over after
``visibility_timeout`` seconds; that counts as an attempt, so a job that keeps
crashing its worker is eventually dead-lettered instead of looping forever.

SIGTERM, SIGINT (Ctrl+C), and SIGBREAK stop the worker gracefully: it takes no
new jobs and waits up to ``shutdown_grace`` seconds for running ones. Jobs still
running after that are left unacknowledged, so another worker redelivers them.
A second signal skips the wait.
"""

from __future__ import annotations

import functools
import multiprocessing
import os
import random
import signal
import socket
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from trustmesh.obs.logging import get_logger
from trustmesh.obs.metrics import (
    JOB_DURATION,
    JOB_QUEUE,
    JOBS_TOTAL,
    QUEUE_ERRORS,
    RUNS_REAPED,
    WORKER_IN_FLIGHT,
)
from trustmesh.store import (
    Database,
    claim_run,
    finish_run,
    reap_stale_runs,
    release_run,
)
from trustmesh.worker.queue import JobMessage, RedisJobQueue
from trustmesh.worker.runner import JobOutcome, JobResult, execute_job

if TYPE_CHECKING:
    from multiprocessing.connection import Connection
    from multiprocessing.process import BaseProcess

    from trustmesh.config import Settings

log = get_logger("trustmesh.worker")

BACKOFF_CAP_SECONDS = 600.0


def default_worker_name() -> str:
    return f"{socket.gethostname()}-{os.getpid()}"


def retry_delay(
    attempt: int, base: float, cap: float = BACKOFF_CAP_SECONDS, jitter: float = 0.2
) -> float:
    """Exponential backoff for retry number ``attempt`` (1-based), with jitter."""

    delay = min(cap, base * 2 ** max(0, attempt - 1))
    # Jitter spreads retries of many jobs that failed together; not security.
    return float(delay * random.uniform(1 - jitter, 1 + jitter))


@dataclass
class WorkerConfig:
    name: str = field(default_factory=default_worker_name)
    concurrency: int = 2
    isolation: Literal["process", "thread"] = "process"
    job_timeout: float = 900.0
    max_attempts: int = 3
    retry_backoff: float = 10.0
    visibility_timeout: float = 60.0
    stale_after: float = 21_600.0
    shutdown_grace: float = 25.0
    block_ms: int = 1000
    reap_interval: float = 300.0
    stats_interval: float = 5.0

    @classmethod
    def from_settings(cls, settings: Settings, **overrides: Any) -> WorkerConfig:
        values: dict[str, Any] = {
            "concurrency": settings.worker_concurrency,
            "isolation": settings.worker_isolation,
            "job_timeout": float(settings.job_timeout),
            "max_attempts": settings.job_max_attempts,
            "retry_backoff": settings.job_retry_backoff,
            "visibility_timeout": float(settings.queue_visibility_timeout),
            "stale_after": float(settings.run_stale_after),
            "shutdown_grace": float(settings.worker_shutdown_grace),
        }
        values.update(
            {key: value for key, value in overrides.items() if value is not None}
        )
        return cls(**values)


class _Abandoned(Exception):
    """The worker is stopping and gave up waiting for this job."""


def _exit_with_parent() -> None:
    """In a job's child process: exit as soon as the parent worker dies.

    Without this, a worker killed mid-job (OOM kill, SIGKILL) would leave its child
    running as an orphan until the job finished. The job is redelivered to another
    worker anyway, and the orphan's late result would be fenced out.
    """

    parent = multiprocessing.parent_process()
    if parent is None:
        return

    def watch() -> None:
        parent.join()  # returns when the parent process is gone
        os._exit(70)

    threading.Thread(target=watch, name="trustmesh-parent-watch", daemon=True).start()


def _child_main(
    db_url: str,
    run_id: str,
    environment_id: str,
    kind: str,
    attempt: int,
    conn: Connection,
) -> None:
    """Entry point of a job's child process: execute and report back on ``conn``."""

    # Ctrl+C reaches every process in the console group; the parent decides
    # when a job stops, so the child ignores it.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    _exit_with_parent()
    try:
        from trustmesh.config import get_settings
        from trustmesh.obs.logging import configure_logging

        configure_logging(get_settings().log_level)
    except Exception:  # logging setup must never stop the job
        pass
    try:
        result = execute_job(Database(url=db_url), run_id, environment_id, kind, attempt)
    except Exception as exc:  # the database failed while recording: retryable
        result = JobResult(JobOutcome.RETRY, f"{type(exc).__name__}: {exc}")
    conn.send((result.outcome.value, result.error))
    conn.close()


def _terminate(process: BaseProcess) -> None:
    process.terminate()
    process.join(5)
    if process.is_alive():
        process.kill()
        process.join(5)


@dataclass
class WorkerSummary:
    counts: dict[str, int] = field(default_factory=dict)

    def add(self, outcome: str) -> None:
        self.counts[outcome] = self.counts.get(outcome, 0) + 1


class Worker:
    """Pulls jobs from a :class:`RedisJobQueue` and runs them against a database."""

    def __init__(
        self,
        db: Database,
        queue: RedisJobQueue,
        config: WorkerConfig | None = None,
        *,
        db_url: str | None = None,
    ) -> None:
        self.db = db
        self.queue = queue
        self.config = config or WorkerConfig()
        self.db_url = db_url or db.url
        self.summary = WorkerSummary()
        self._stop = threading.Event()  # take no new jobs
        self._abandon = threading.Event()  # stop waiting for running jobs
        self._finished = threading.Event()
        self._wake = threading.Event()
        self._lock = threading.Lock()
        self._inflight: dict[str, JobMessage] = {}
        self._started_at = datetime.now(UTC).isoformat()

    # -- control --------------------------------------------------------------------

    def stop(self) -> None:
        """Ask the worker to stop gracefully (safe from any thread)."""

        self._stop.set()
        self._wake.set()

    def run(
        self, *, burst: bool = False, install_signal_handlers: bool = True
    ) -> WorkerSummary:
        """Process jobs until stopped (or, with ``burst``, until the queue is empty)."""

        cfg = self.config
        self.queue.ensure_group()
        previous = self._install_signals() if install_signal_handlers else {}
        log.info(
            "worker_started",
            worker=cfg.name,
            concurrency=cfg.concurrency,
            isolation=cfg.isolation,
            burst=burst,
        )
        self._heartbeat_once()
        heartbeat = threading.Thread(
            target=self._heartbeat_loop, name="trustmesh-heartbeat", daemon=True
        )
        heartbeat.start()
        pool = ThreadPoolExecutor(
            max_workers=cfg.concurrency, thread_name_prefix="trustmesh-job"
        )
        try:
            self._loop(pool, burst)
        finally:
            self._shutdown(pool)
            for sig, handler in previous.items():
                signal.signal(sig, handler)
        return self.summary

    def _loop(self, pool: ThreadPoolExecutor, burst: bool) -> None:
        cfg = self.config
        next_reap = next_stats = 0.0
        error_backoff = 0.0
        while not self._stop.is_set():
            try:
                now = time.monotonic()
                if now >= next_reap:
                    self._reap()
                    next_reap = now + cfg.reap_interval
                if now >= next_stats:
                    self._publish_stats()
                    next_stats = now + cfg.stats_interval
                self.queue.promote_due()
                messages = self._fetch(burst)
                error_backoff = 0.0
            except Exception as exc:  # Redis or the database is down: keep going
                QUEUE_ERRORS.inc()
                error_backoff = min(30.0, max(1.0, error_backoff * 2))
                log.error("worker_loop_error", error=str(exc), retry_in=error_backoff)
                self._stop.wait(error_backoff)
                continue
            for message in messages:
                self._dispatch(pool, message)
            if messages:
                continue
            if burst and self._drained():
                break
            if self._free_slots() == 0:
                self._wake.wait(0.5)
                self._wake.clear()

    # -- fetching -------------------------------------------------------------------

    def _free_slots(self) -> int:
        with self._lock:
            return self.config.concurrency - len(self._inflight)

    def _fetch(self, burst: bool) -> list[JobMessage]:
        cfg = self.config
        free = self._free_slots()
        if free <= 0:
            return []
        messages = self.queue.reclaim(cfg.name, int(cfg.visibility_timeout * 1000), free)
        if len(messages) < free:
            if messages:
                block = 0
            else:
                block = min(cfg.block_ms, 200) if burst else cfg.block_ms
                due_in = self.queue.next_due_in()
                if due_in is not None:
                    block = max(1, min(block, int(due_in * 1000)))
            messages += self.queue.read(cfg.name, free - len(messages), block)
        with self._lock:
            return [m for m in messages if m.message_id not in self._inflight]

    def _drained(self) -> bool:
        """Burst mode: nothing running, waiting, or scheduled for retry."""

        with self._lock:
            if self._inflight:
                return False
        stats = self.queue.stats()
        if stats.delayed:
            due_in = self.queue.next_due_in() or 0.0
            self._stop.wait(min(due_in, 1.0))
            return False
        return stats.waiting == 0

    def _dispatch(self, pool: ThreadPoolExecutor, message: JobMessage) -> None:
        with self._lock:
            self._inflight[message.message_id] = message
            WORKER_IN_FLIGHT.set(len(self._inflight))
        future = pool.submit(self._handle, message)
        future.add_done_callback(functools.partial(self._done, message))

    def _done(self, message: JobMessage, future: Future[None]) -> None:
        with self._lock:
            self._inflight.pop(message.message_id, None)
            WORKER_IN_FLIGHT.set(len(self._inflight))
        error = future.exception()
        if error is not None and not isinstance(error, _Abandoned):
            # Not acknowledged: the job is redelivered after the visibility timeout.
            QUEUE_ERRORS.inc()
            log.error("job_handler_error", run_id=message.run_id, error=str(error))
        self._wake.set()

    # -- one job --------------------------------------------------------------------

    def _count(self, kind: str, outcome: str) -> None:
        JOBS_TOTAL.labels(kind=kind, outcome=outcome).inc()
        self.summary.add(outcome)

    def _handle(self, message: JobMessage) -> None:
        cfg = self.config
        kind = message.kind
        attempt = claim_run(
            self.db, message.run_id, cfg.name, kind=kind, takeover=message.reclaimed
        )
        if attempt is None:
            self._count(kind, "skipped")
            self.queue.ack(message.message_id)
            return
        if attempt > cfg.max_attempts:
            error = (
                f"gave up after {cfg.max_attempts} attempts "
                "(the job kept failing or crashing its worker)"
            )
            finish_run(self.db, message.run_id, attempt, "failed", error=error)
            self.queue.dead_letter(message, error, attempt)
            self.queue.ack(message.message_id)
            self._count(kind, "dead_lettered")
            return

        log.info(
            "job_started",
            run_id=message.run_id,
            kind=kind,
            attempt=attempt,
            reclaimed=message.reclaimed,
        )
        started = time.monotonic()
        result = self._execute(message, attempt)
        JOB_DURATION.labels(kind=kind).observe(time.monotonic() - started)
        self._settle(message, attempt, result)
        self.queue.ack(message.message_id)

    def _settle(self, message: JobMessage, attempt: int, result: JobResult) -> None:
        cfg = self.config
        kind = message.kind
        if result.outcome is JobOutcome.TIMED_OUT:
            error = f"timed out after {cfg.job_timeout:g}s (attempt {attempt})"
            finish_run(self.db, message.run_id, attempt, "failed", error=error)
            log.error("job_timed_out", run_id=message.run_id, kind=kind, attempt=attempt)
            self._count(kind, "timed_out")
        elif result.outcome is JobOutcome.RETRY:
            if attempt < cfg.max_attempts:
                delay = retry_delay(attempt, cfg.retry_backoff)
                note = (
                    f"attempt {attempt} failed, retrying in {delay:.0f}s: {result.error}"
                )
                if release_run(self.db, message.run_id, attempt, note):
                    self.queue.schedule(message, delay)
                    log.warning(
                        "job_retry_scheduled",
                        run_id=message.run_id,
                        attempt=attempt,
                        delay=round(delay, 2),
                        error=result.error,
                    )
                self._count(kind, "retried")
            else:
                error = f"gave up after {attempt} attempts: {result.error}"
                finish_run(self.db, message.run_id, attempt, "failed", error=error)
                self.queue.dead_letter(message, error, attempt)
                log.error("job_dead_lettered", run_id=message.run_id, attempts=attempt)
                self._count(kind, "dead_lettered")
        else:
            self._count(kind, result.outcome.value)

    def _execute(self, message: JobMessage, attempt: int) -> JobResult:
        if self.config.isolation == "process":
            return self._execute_in_process(message, attempt)
        return self._execute_in_thread(message, attempt)

    def _wait(self, alive: Any, join: Any) -> bool:
        """Wait for a job up to the timeout. True when it finished in time."""

        deadline = time.monotonic() + self.config.job_timeout
        while alive():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            if self._abandon.is_set():
                raise _Abandoned
            join(min(0.2, remaining))
        return True

    def _execute_in_thread(self, message: JobMessage, attempt: int) -> JobResult:
        box: list[JobResult] = []

        def target() -> None:
            try:
                box.append(
                    execute_job(
                        self.db,
                        message.run_id,
                        message.environment_id,
                        message.kind,
                        attempt,
                    )
                )
            except Exception as exc:
                box.append(JobResult(JobOutcome.RETRY, f"{type(exc).__name__}: {exc}"))

        thread = threading.Thread(
            target=target, name=f"trustmesh-run-{message.run_id[:12]}", daemon=True
        )
        thread.start()
        if not self._wait(thread.is_alive, thread.join):
            # The thread cannot be stopped; its late result is fenced out.
            return JobResult(JobOutcome.TIMED_OUT)
        return (
            box[0]
            if box
            else JobResult(JobOutcome.RETRY, "job thread ended without a result")
        )

    def _execute_in_process(self, message: JobMessage, attempt: int) -> JobResult:
        ctx = multiprocessing.get_context("spawn")
        receiver, sender = ctx.Pipe(duplex=False)
        process = ctx.Process(
            target=_child_main,
            args=(
                self.db_url,
                message.run_id,
                message.environment_id,
                message.kind,
                attempt,
                sender,
            ),
            name=f"trustmesh-run-{message.run_id[:12]}",
        )
        process.start()
        sender.close()
        try:
            try:
                finished = self._wait(process.is_alive, process.join)
            except _Abandoned:
                _terminate(process)
                raise
            if not finished:
                _terminate(process)
                return JobResult(JobOutcome.TIMED_OUT)
            # The child has exited, so this returns its report or hits end of
            # file at once. A child that died first (OOM kill, crash) closed its
            # end without writing: EOFError on POSIX, BrokenPipeError on Windows.
            try:
                outcome, error = receiver.recv()
            except (EOFError, OSError):
                return JobResult(
                    JobOutcome.RETRY,
                    f"job process exited with code {process.exitcode} "
                    "before reporting a result",
                )
            return JobResult(JobOutcome(outcome), error)
        finally:
            receiver.close()

    # -- housekeeping ---------------------------------------------------------------

    def _heartbeat_once(self) -> None:
        cfg = self.config
        with self._lock:
            ids = list(self._inflight)
        self.queue.touch(cfg.name, ids)
        self.queue.register_worker(
            cfg.name,
            {
                "name": cfg.name,
                "pid": os.getpid(),
                "started_at": self._started_at,
                "concurrency": cfg.concurrency,
                "isolation": cfg.isolation,
                "in_flight": len(ids),
                "stopping": self._stop.is_set(),
            },
            ttl_seconds=int(cfg.visibility_timeout * 2) + 1,
        )

    def _heartbeat_loop(self) -> None:
        interval = max(0.5, self.config.visibility_timeout / 3)
        while not self._finished.wait(interval):
            try:
                self._heartbeat_once()
            except Exception as exc:
                QUEUE_ERRORS.inc()
                log.warning("worker_heartbeat_error", error=str(exc))

    def _reap(self) -> None:
        reaped = reap_stale_runs(self.db, self.config.stale_after)
        if reaped:
            RUNS_REAPED.inc(len(reaped))
            log.warning("runs_reaped", count=len(reaped), run_ids=reaped[:20])

    def _publish_stats(self) -> None:
        stats = self.queue.stats()
        JOB_QUEUE.labels(state="waiting").set(stats.waiting)
        JOB_QUEUE.labels(state="in_flight").set(stats.in_flight)
        JOB_QUEUE.labels(state="delayed").set(stats.delayed)
        JOB_QUEUE.labels(state="dead").set(stats.dead)

    def _shutdown(self, pool: ThreadPoolExecutor) -> None:
        self._stop.set()
        deadline = time.monotonic() + self.config.shutdown_grace
        with self._lock:
            waiting_for = len(self._inflight)
        if waiting_for:
            log.info(
                "worker_draining", in_flight=waiting_for, grace=self.config.shutdown_grace
            )
        while time.monotonic() < deadline and not self._abandon.is_set():
            with self._lock:
                if not self._inflight:
                    break
            self._wake.wait(0.2)
            self._wake.clear()
        with self._lock:
            left = len(self._inflight)
        if left:
            log.warning(
                "worker_abandoning_jobs", count=left, note="they will be redelivered"
            )
        self._abandon.set()
        pool.shutdown(wait=True, cancel_futures=True)
        self._finished.set()
        try:
            self.queue.unregister_worker(self.config.name)
        except Exception as exc:
            log.warning("worker_unregister_error", error=str(exc))
        WORKER_IN_FLIGHT.set(0)
        log.info("worker_stopped", worker=self.config.name, **self.summary.counts)

    def _install_signals(self) -> dict[int, Any]:
        if threading.current_thread() is not threading.main_thread():
            return {}

        def handler(signum: int, _frame: Any) -> None:
            if self._stop.is_set():
                log.warning("worker_forced_stop", signal=signum)
                self._abandon.set()
                return
            log.info("worker_stop_requested", signal=signum)
            self.stop()

        previous: dict[int, Any] = {}
        for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            sig = getattr(signal, name, None)
            if sig is not None:
                previous[sig] = signal.signal(sig, handler)
        return previous
