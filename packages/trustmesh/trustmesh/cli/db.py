"""``trustmesh db``: inspect and migrate the database schema."""

from __future__ import annotations

import json
import logging

import typer
from rich.console import Console

console = Console()
db_app = typer.Typer(help="Inspect and migrate the database schema.")


def _safe(url: str) -> str:
    from sqlalchemy.engine import make_url

    try:
        return make_url(url).render_as_string(hide_password=True)
    except Exception:  # an unparsable URL is not worth echoing at all
        return "<invalid database URL>"


def _database_url(url: str | None) -> str:
    if url:
        return url
    from pydantic import ValidationError

    from trustmesh.config import get_settings

    try:
        return get_settings().database_url
    except ValidationError as exc:
        console.print(f"[red]error:[/red] invalid TRUSTMESH_* configuration: {exc}")
        raise typer.Exit(code=1) from exc


def _quiet_alembic(verbose: bool) -> None:
    """Alembic logs its plugin setup at INFO; the commands print their own summary."""

    logging.getLogger("alembic").setLevel(logging.INFO if verbose else logging.WARNING)


URL_OPTION = typer.Option(
    None,
    "--url",
    help="database URL (default: TRUSTMESH_DATABASE_URL)",
    show_default=False,
)


@db_app.command("upgrade")
def upgrade(
    revision: str = typer.Option("head", help="target revision"),
    url: str | None = URL_OPTION,
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="show each migration step as Alembic runs it"
    ),
) -> None:
    """Migrate the schema, adopting a database the service created on its own.

    Safe to run from several processes at once: on Postgres an advisory lock lets
    one of them migrate while the others wait, then find nothing to do.
    """

    _quiet_alembic(verbose)  # before importing alembic, which logs on import
    from sqlalchemy.exc import SQLAlchemyError

    from trustmesh.store.migrate import upgrade_database

    resolved = _database_url(url)
    try:
        result = upgrade_database(resolved, revision)
    except SQLAlchemyError as exc:
        console.print(
            f"[red]error:[/red] migrating {_safe(resolved)} failed: "
            f"{type(exc).__name__}: {exc.orig if hasattr(exc, 'orig') else exc}"
        )
        raise typer.Exit(code=1) from exc
    if result.adopted:
        console.print(
            "adopted an unversioned database created by the service "
            "(stamped at the baseline revision)"
        )
    if result.changed:
        console.print(f"migrated {result.before or 'empty'} -> {result.after}")
    else:
        console.print(f"already at {result.after}")


@db_app.command("status")
def status(
    url: str | None = URL_OPTION,
    check: bool = typer.Option(
        False, "--check", help="exit 1 unless the schema is at the latest revision"
    ),
    as_json: bool = typer.Option(False, "--json", help="machine-readable output"),
) -> None:
    """Show the schema revision and whether it is current."""

    _quiet_alembic(False)  # before importing alembic, which logs on import
    from sqlalchemy.exc import SQLAlchemyError

    from trustmesh.store.migrate import migration_status

    resolved = _database_url(url)
    try:
        state = migration_status(resolved)
    except SQLAlchemyError as exc:
        console.print(
            f"[red]error:[/red] cannot read {_safe(resolved)}: {type(exc).__name__}"
        )
        raise typer.Exit(code=1) from exc
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "database": _safe(resolved),
                    "current": state.current,
                    "head": state.head,
                    "up_to_date": state.up_to_date,
                    "unversioned_tables": state.unversioned_tables,
                }
            )
        )
    else:
        console.print(f"database: {_safe(resolved)}")
        console.print(f"current:  {state.current or 'none'}")
        console.print(f"latest:   {state.head}")
        if state.up_to_date:
            console.print("[green]up to date[/green]")
        elif state.unversioned_tables:
            console.print(
                "created by the service without migrations; "
                "'trustmesh db upgrade' adopts it"
            )
        else:
            console.print("behind: run 'trustmesh db upgrade'")
    if check and not state.up_to_date:
        raise typer.Exit(code=1)
