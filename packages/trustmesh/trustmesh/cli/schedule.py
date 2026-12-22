"""``trustmesh schedule`` and ``trustmesh integrations``: scheduled scans and alerts.

Both work directly on the service database (``TRUSTMESH_DATABASE_URL``, or
``--db``). Integration secrets are given with ``--secret KEY=ENVVAR`` so the
value is read from the environment and never appears in shell history; they are
stored encrypted with ``TRUSTMESH_SECRET_KEY`` and never printed.
"""

from __future__ import annotations

import json
import os
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

console = Console()
schedule_app = typer.Typer(
    help="Scheduled scans: add, list, run, and the scheduler loop."
)
integrations_app = typer.Typer(
    help="Alert integrations (Slack, Teams, PagerDuty, Jira, signed webhook)."
)

DB_HELP = "database URL (default: TRUSTMESH_DATABASE_URL)"
TENANT_HELP = "tenant that owns it (the API key's tenant)"


def _db(url: str | None) -> Any:
    from trustmesh.config import get_settings
    from trustmesh.store.db import Database

    return Database(url=url or get_settings().database_url)


def _box() -> Any:
    from trustmesh.schedule.secrets import SecretBox, SecretKeyError

    try:
        return SecretBox.from_env()
    except SecretKeyError as exc:
        raise typer.BadParameter(str(exc)) from exc


def _print_result(result: Any) -> None:
    data = result.to_dict()
    if data["status"] == "error":
        console.print(f"[red]{data['schedule_id']}: error: {data['error']}[/red]")
        return
    note = (
        "baseline recorded"
        if data["baseline"]
        else f"{data['new']} new, {data['resolved']} resolved"
    )
    console.print(
        f"{data['schedule_id']}: {data['status']}, {data['total']} paths, {note}"
    )
    for delivery in data["deliveries"]:
        line = f"  {delivery['kind']} {delivery['integration_id']}: sent {delivery['sent']}, skipped {delivery['skipped']}"
        if delivery["error"]:
            line += f", [red]{delivery['error']}[/red]"
        console.print(line)


@schedule_app.command("add")
def schedule_add(
    environment_id: str = typer.Option(
        ..., "--env", help="stored environment id to scan"
    ),
    cron: str = typer.Option(
        ..., "--cron", help="cron expression (UTC), or @hourly, @daily"
    ),
    name: str = typer.Option(None, "--name", help="a display name"),
    source: str = typer.Option(
        "environment",
        "--source",
        help="'environment' (re-analyze the stored document) or 'aws' (a live read)",
    ),
    profile: str = typer.Option(None, "--profile", help="AWS profile for --source aws"),
    region: str = typer.Option(None, "--region", help="AWS region for --source aws"),
    tenant: str = typer.Option("default", "--tenant", help=TENANT_HELP),
    db_url: str = typer.Option(None, "--db", help=DB_HELP),
) -> None:
    """Add a recurring scan of an environment."""

    from trustmesh.schedule import store
    from trustmesh.schedule.cron import CronError

    spec: dict[str, Any] = {"kind": source}
    if source == "aws":
        spec.update({"profile": profile, "region": region})
    try:
        item = store.create_schedule(
            _db(db_url),
            tenant=tenant,
            environment_id=environment_id,
            cron=cron,
            name=name,
            source=spec,
        )
    except (CronError, store.ScheduleError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"added schedule {item['id']}; next run {item['next_run_at']}")


@schedule_app.command("list")
def schedule_list(
    tenant: str = typer.Option(None, "--tenant", help="only this tenant (default: all)"),
    db_url: str = typer.Option(None, "--db", help=DB_HELP),
) -> None:
    """List schedules with their next run and last result."""

    from trustmesh.schedule import store

    table = Table(title="Schedules")
    for column in ("id", "tenant", "environment", "cron", "source", "next run", "last"):
        table.add_column(column)
    for item in store.list_schedules(_db(db_url), tenant):
        summary = item["last_summary"] or {}
        last = item["last_status"] or "-"
        if summary:
            last += f" ({summary.get('total', 0)} paths, {summary.get('new', 0)} new)"
        table.add_row(
            item["id"],
            item["tenant"],
            item["environment_id"],
            item["cron"] + ("" if item["enabled"] else " (disabled)"),
            item["source"]["kind"],
            item["next_run_at"] or "-",
            last,
        )
    console.print(table)


@schedule_app.command("remove")
def schedule_remove(
    schedule_id: str = typer.Argument(..., help="schedule id"),
    tenant: str = typer.Option(None, "--tenant", help=TENANT_HELP),
    db_url: str = typer.Option(None, "--db", help=DB_HELP),
) -> None:
    """Delete a schedule."""

    from trustmesh.schedule import store

    if not store.delete_schedule(_db(db_url), schedule_id, tenant):
        raise typer.BadParameter(f"no schedule {schedule_id}")
    console.print(f"removed schedule {schedule_id}")


@schedule_app.command("run")
def schedule_run(
    schedule_id: str = typer.Argument(..., help="schedule id"),
    db_url: str = typer.Option(None, "--db", help=DB_HELP),
) -> None:
    """Run one schedule now (its next scheduled run is unchanged)."""

    from trustmesh.schedule import runner, store

    try:
        result = runner.run_schedule(_db(db_url), schedule_id)
    except store.ScheduleError as exc:
        raise typer.BadParameter(str(exc)) from exc
    _print_result(result)
    if result.status == "error":
        raise typer.Exit(code=1)


@schedule_app.command("run-due")
def schedule_run_due(db_url: str = typer.Option(None, "--db", help=DB_HELP)) -> None:
    """Run every schedule that is due, once (for cron or a Kubernetes CronJob)."""

    from trustmesh.schedule import runner

    results = runner.run_due(_db(db_url))
    for result in results:
        _print_result(result)
    console.print(f"{len(results)} schedule(s) run.")


@schedule_app.command("serve")
def schedule_serve(
    interval: float = typer.Option(
        30.0, "--interval", min=1.0, help="seconds between checks"
    ),
    db_url: str = typer.Option(None, "--db", help=DB_HELP),
) -> None:
    """Run due schedules every --interval seconds until interrupted."""

    import signal
    import threading

    from trustmesh.schedule import runner

    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
    console.print(f"scheduler checking every {interval:g}s; Ctrl+C to stop")

    def report(results: list[Any]) -> None:
        for result in results:
            _print_result(result)

    runner.serve(_db(db_url), interval=interval, stop=stop, on_results=report)


def _settings(pairs: list[str], secrets: list[str]) -> dict[str, str]:
    config: dict[str, str] = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise typer.BadParameter(f"--set takes KEY=VALUE, got {pair!r}")
        config[key] = value
    for pair in secrets:
        key, sep, variable = pair.partition("=")
        if not sep or not key or not variable:
            raise typer.BadParameter(f"--secret takes KEY=ENVVAR, got {pair!r}")
        secret = os.environ.get(variable)
        if not secret:
            raise typer.BadParameter(f"environment variable {variable} is not set")
        config[key] = secret
    return config


@integrations_app.command("add")
def integrations_add(
    kind: str = typer.Argument(..., help="slack|teams|pagerduty|jira|webhook"),
    name: str = typer.Option(..., "--name", help="a display name"),
    settings: list[str] = typer.Option(
        None, "--set", help="a non-secret setting KEY=VALUE (url, project, email, ...)"
    ),
    secrets: list[str] = typer.Option(
        None,
        "--secret",
        help="a secret setting KEY=ENVVAR, read from that environment variable "
        "(webhook_url, routing_key, api_token, secret)",
    ),
    min_severity: str = typer.Option(
        "high", "--min-severity", help="lowest severity sent"
    ),
    renotify_days: int = typer.Option(
        7,
        "--renotify-days",
        min=0,
        help="re-send a still-open finding after N days (0: never)",
    ),
    tenant: str = typer.Option("default", "--tenant", help=TENANT_HELP),
    db_url: str = typer.Option(None, "--db", help=DB_HELP),
) -> None:
    """Add an alert destination. Secrets are encrypted at rest."""

    from trustmesh.monitor.integrations import IntegrationError
    from trustmesh.schedule import store

    config = _settings(settings or [], secrets or [])
    try:
        item = store.create_integration(
            _db(db_url),
            _box(),
            tenant=tenant,
            kind=kind,
            name=name,
            config=config,
            min_severity=min_severity,
            renotify_days=renotify_days,
        )
    except (IntegrationError, store.ScheduleError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"added {kind} integration {item['id']}")


@integrations_app.command("list")
def integrations_list(
    tenant: str = typer.Option(None, "--tenant", help="only this tenant (default: all)"),
    db_url: str = typer.Option(None, "--db", help=DB_HELP),
) -> None:
    """List integrations (secrets masked)."""

    from trustmesh.schedule import store

    table = Table(title="Integrations")
    for column in (
        "id",
        "tenant",
        "kind",
        "name",
        "min severity",
        "config",
        "last error",
    ):
        table.add_column(column)
    for item in store.list_integrations(_db(db_url), tenant):
        table.add_row(
            item["id"],
            item["tenant"],
            item["kind"],
            item["name"],
            item["min_severity"],
            json.dumps(item["config"], sort_keys=True),
            item["last_error"] or "",
        )
    console.print(table)


@integrations_app.command("remove")
def integrations_remove(
    integration_id: str = typer.Argument(..., help="integration id"),
    tenant: str = typer.Option(None, "--tenant", help=TENANT_HELP),
    db_url: str = typer.Option(None, "--db", help=DB_HELP),
) -> None:
    """Delete an integration."""

    from trustmesh.schedule import store

    if not store.delete_integration(_db(db_url), integration_id, tenant):
        raise typer.BadParameter(f"no integration {integration_id}")
    console.print(f"removed integration {integration_id}")


@integrations_app.command("test")
def integrations_test(
    integration_id: str = typer.Argument(..., help="integration id"),
    tenant: str = typer.Option("default", "--tenant", help=TENANT_HELP),
    db_url: str = typer.Option(None, "--db", help=DB_HELP),
) -> None:
    """Send a harmless sample alert to one integration."""

    from datetime import UTC, datetime

    from trustmesh.monitor.integrations import sample_alert
    from trustmesh.schedule import runner, store

    db = _db(db_url)
    items = store.integration_configs(db, _box(), tenant, integration_id)
    if not items:
        raise typer.BadParameter(f"no integration {integration_id} for tenant {tenant}")
    items[0]["min_severity"] = "low"
    delivery = runner.deliver(
        db, sample_alert(), items, tenant=tenant, now=datetime.now(UTC), dedupe=False
    )[0]
    if delivery.error:
        console.print(f"[red]failed: {delivery.error}[/red]")
        raise typer.Exit(code=1)
    console.print("sample alert delivered")


@integrations_app.command("key")
def integrations_key() -> None:
    """Print a new Fernet key for TRUSTMESH_SECRET_KEY (put new keys first)."""

    from trustmesh.schedule.secrets import generate_key

    console.print(generate_key(), soft_wrap=True, highlight=False)


@integrations_app.command("rotate")
def integrations_rotate(db_url: str = typer.Option(None, "--db", help=DB_HELP)) -> None:
    """Re-encrypt every stored secret with the first key in TRUSTMESH_SECRET_KEY."""

    from trustmesh.schedule import store
    from trustmesh.schedule.secrets import SecretKeyError

    try:
        count = store.rotate_secrets(_db(db_url), _box())
    except SecretKeyError as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"re-encrypted {count} integration secret(s)")
