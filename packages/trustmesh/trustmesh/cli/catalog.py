"""``trustmesh catalog``: inspect and refresh the AWS action catalog."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

catalog_app = typer.Typer(
    help="Inspect and refresh the AWS action catalog.", no_args_is_help=True
)
console = Console()


@catalog_app.command("info")
def info(
    fmt: str = typer.Option("text", "--format", "-f", help="text or json"),
) -> None:
    """Show which catalog is loaded and how large it is."""

    from trustmesh.policy.catalog import (
        catalog_path,
        load_catalog,
        load_escalation_actions,
    )

    catalog = load_catalog()
    override = catalog_path()
    data = {
        "version": catalog.version,
        "generated": catalog.generated,
        "source": catalog.source,
        "file": str(override) if override else "bundled",
        "services": len(catalog.services),
        "actions": len(catalog.all_actions),
        "escalation_actions": len(load_escalation_actions()),
    }
    if fmt == "json":
        typer.echo(json.dumps(data, indent=2))
        return
    if fmt != "text":
        raise typer.BadParameter("use text or json", param_hint="--format")
    for key, value in data.items():
        console.print(f"[cyan]{key.replace('_', ' '):<19}[/cyan] {escape(str(value))}")


@catalog_app.command("show")
def show(
    pattern: str = typer.Argument(
        ..., help="an action, or a pattern such as iam:Pass* or s3:*"
    ),
    fmt: str = typer.Option("text", "--format", "-f", help="text or json"),
    limit: int = typer.Option(50, "--limit", min=1, help="rows to print in text mode"),
) -> None:
    """Show the access level, resource types, and condition keys of actions."""

    from trustmesh.policy.catalog import load_catalog

    catalog = load_catalog()
    names = sorted(catalog.expand([pattern]), key=str.lower)
    if not names:
        raise typer.BadParameter(f"no action in the catalog matches {pattern!r}")
    rows = [catalog.info(name) for name in names]
    if fmt == "json":
        typer.echo(
            json.dumps(
                [
                    {
                        "action": r.action,
                        "access": r.access,
                        "resources": list(r.resources),
                        "condition_keys": list(r.condition_keys),
                    }
                    for r in rows
                    if r is not None
                ],
                indent=2,
            )
        )
        return
    if fmt != "text":
        raise typer.BadParameter("use text or json", param_hint="--format")
    table = Table(title=f"{len(names)} action(s) match {escape(pattern)}")
    table.add_column("action", style="cyan", no_wrap=True)
    table.add_column("access")
    table.add_column("resources")
    table.add_column("condition keys")
    for row in rows[:limit]:
        if row is None:
            continue
        table.add_row(
            row.action,
            row.access,
            ", ".join(row.resources),
            ", ".join(row.condition_keys),
        )
    console.print(table)
    if len(rows) > limit:
        console.print(f"... {len(rows) - limit} more (use --limit or --format json)")


@catalog_app.command("update")
def update(
    out: Path = typer.Option(
        ..., "--out", "-o", help="where to write the refreshed catalog (JSON)"
    ),
    workers: int = typer.Option(
        16, "--workers", min=1, max=64, help="documents fetched at once"
    ),
) -> None:
    """Fetch AWS's Service Authorization Reference and write a fresh catalog.

    Only AWS's published reference is read. Point TrustMesh at the new file with
    TRUSTMESH_CATALOG.
    """

    from trustmesh.policy.catalog import load_catalog
    from trustmesh.policy.catalog_build import (
        CatalogBuildError,
        build_catalog,
        diff_summary,
        dump_catalog,
    )

    try:
        with console.status("reading the AWS Service Authorization Reference"):
            fresh = build_catalog(max_workers=workers)
    except CatalogBuildError as exc:
        raise typer.BadParameter(str(exc)) from exc
    current = load_catalog()
    before = {
        "services": {
            s: [a.split(":", 1)[1] for a in current.service_actions(s)]
            for s in current.services
        }
    }
    changes = diff_summary(before, fresh)
    out.write_text(dump_catalog(fresh), encoding="utf-8", newline="\n")
    total = sum(len(s["actions"]) for s in fresh["services"].values())
    console.print(
        f"wrote {escape(str(out))}: {len(fresh['services'])} services, {total} actions "
        f"({len(changes['added'])} added, {len(changes['removed'])} removed vs the loaded catalog)"
    )
    console.print(f"use it with: TRUSTMESH_CATALOG={escape(str(out))}")
