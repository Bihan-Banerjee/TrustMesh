"""``trustmesh worker`` and ``trustmesh queue``: run and inspect the job queue."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

import typer
from rich.console import Console
from rich.table import Table

if TYPE_CHECKING:
    from trustmesh.config import Settings
    from trustmesh.worker.queue import RedisJobQueue

console = Console()
queue_app = typer.Typer(help="Inspect and manage the Redis job queue.")


def redact_url(url: str) -> str:
    """A Redis URL with any password hidden, safe to print."""

    parts = urlsplit(url)
    if parts.password is None:
        return url
    host = parts.hostname or ""
    if parts.port is not None:
        host = f"{host}:{parts.port}"
    user = f"{parts.username}:***@" if parts.username else ":***@"
    return urlunsplit(
        (parts.scheme, user + host, parts.path, parts.query, parts.fragment)
    )


def _fail(message: str) -> typer.Exit:
    console.print(f"[red]error:[/red] {message}")
    return typer.Exit(code=1)


def _settings() -> Settings:
    from pydantic import ValidationError

    from trustmesh.config import get_settings

    try:
        settings = get_settings()
    except ValidationError as exc:
        raise _fail(f"invalid TRUSTMESH_* configuration: {exc}") from exc
    if not settings.redis_url:
        raise _fail(
            "the job queue needs Redis: set TRUSTMESH_REDIS_URL "
            "(and TRUSTMESH_QUEUE_BACKEND=redis on the API)"
        )
    return settings


def open_queue(settings: Settings) -> RedisJobQueue:
    """Connect to the queue, failing with a clear message when Redis is unreachable."""

    from trustmesh.worker.queue import RedisJobQueue

    assert settings.redis_url is not None
    queue = RedisJobQueue.from_url(settings.redis_url, settings.queue_prefix)
    try:
        queue.ping()
    except Exception as exc:
        raise _fail(
            f"cannot reach Redis at {redact_url(settings.redis_url)}: {type(exc).__name__}"
        ) from exc
    return queue


def _database(settings: Settings) -> Any:
    from trustmesh.store import Database, SchemaOutOfDateError

    try:
        return Database(url=settings.database_url)
    except SchemaOutOfDateError as exc:
        raise _fail(str(exc)) from exc


def worker(
    concurrency: int | None = typer.Option(
        None,
        min=1,
        max=64,
        help="jobs run at once (default TRUSTMESH_WORKER_CONCURRENCY)",
    ),
    isolation: str | None = typer.Option(
        None,
        help="process (killable on timeout) or thread (default TRUSTMESH_WORKER_ISOLATION)",
    ),
    burst: bool = typer.Option(False, "--burst", help="exit once the queue is empty"),
    name: str | None = typer.Option(None, help="worker name (default host-pid)"),
    metrics_port: int | None = typer.Option(
        None, min=0, max=65535, help="serve Prometheus metrics on this port (0 = off)"
    ),
) -> None:
    """Run jobs from the Redis queue until stopped (Ctrl+C or SIGTERM)."""

    from trustmesh.obs.logging import configure_logging
    from trustmesh.worker.service import Worker, WorkerConfig

    if isolation is not None and isolation not in ("process", "thread"):
        raise typer.BadParameter(
            "must be 'process' or 'thread'", param_hint="--isolation"
        )
    settings = _settings()
    configure_logging(settings.log_level)
    db = _database(settings)
    queue = open_queue(settings)
    port = settings.worker_metrics_port if metrics_port is None else metrics_port
    if port:
        from prometheus_client import start_http_server

        from trustmesh.obs.metrics import REGISTRY

        start_http_server(port, registry=REGISTRY)
        console.print(f"metrics on :{port}/metrics")
    config = WorkerConfig.from_settings(
        settings, concurrency=concurrency, isolation=isolation, name=name
    )
    console.print(
        f"worker [bold]{config.name}[/bold] on {redact_url(settings.redis_url or '')} "
        f"(concurrency {config.concurrency}, {config.isolation} isolation"
        f"{', burst' if burst else ''})"
    )
    try:
        summary = Worker(db, queue, config).run(burst=burst)
    finally:
        queue.close()
    if summary.counts:
        console.print(
            "processed: "
            + ", ".join(f"{k} {v}" for k, v in sorted(summary.counts.items()))
        )


@queue_app.command("status")
def queue_status(
    as_json: bool = typer.Option(False, "--json", help="machine-readable output"),
) -> None:
    """Show queue depth, retries, dead letters, and live workers."""

    queue = open_queue(_settings())
    try:
        stats = queue.stats()
    finally:
        queue.close()
    if as_json:
        typer.echo(json.dumps(stats.as_dict(), indent=2))
        return
    table = Table(title="job queue", show_header=False)
    table.add_row("waiting", str(stats.waiting))
    table.add_row("in flight", str(stats.in_flight))
    table.add_row("delayed retries", str(stats.delayed))
    table.add_row("dead letters", str(stats.dead))
    table.add_row("live workers", str(len(stats.workers)))
    console.print(table)
    for info in stats.workers:
        console.print(
            f"  {info.get('name')}: {info.get('in_flight', 0)}/{info.get('concurrency', '?')} "
            f"busy, {info.get('isolation', '?')} isolation"
            f"{', stopping' if info.get('stopping') else ''}"
        )


@queue_app.command("dead")
def queue_dead(
    limit: int = typer.Option(50, min=1, max=1000, help="how many to show"),
) -> None:
    """List jobs that exhausted their attempts."""

    queue = open_queue(_settings())
    try:
        entries = queue.dead_letters(limit)
    finally:
        queue.close()
    if not entries:
        console.print("no dead letters")
        return
    for entry in entries:
        console.print(
            f"{entry.get('run_id')}  {entry.get('kind')}  {entry.get('environment_id')}  "
            f"attempts {entry.get('attempts')}: {entry.get('reason')}"
        )


@queue_app.command("requeue-dead")
def queue_requeue_dead(
    run_id: str | None = typer.Option(None, "--run-id", help="only this run"),
) -> None:
    """Put dead-lettered jobs back on the queue with a fresh attempt count."""

    from trustmesh.store import requeue_run

    settings = _settings()
    db = _database(settings)
    queue = open_queue(settings)
    requeued = skipped = 0
    try:
        for entry in queue.dead_letters(10_000):
            if run_id is not None and entry.get("run_id") != run_id:
                continue
            target = entry.get("run_id", "")
            if target and requeue_run(db, target):
                queue.enqueue(
                    target, entry.get("environment_id", ""), entry.get("kind", "")
                )
                requeued += 1
            else:
                skipped += 1  # unknown run, or no longer failed
            queue.remove_dead(entry["id"])
    finally:
        queue.close()
    console.print(
        f"requeued {requeued}" + (f", dropped {skipped} stale" if skipped else "")
    )
