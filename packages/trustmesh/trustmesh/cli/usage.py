"""``trustmesh ingest cloudtrail``, and the ``--usage`` option other commands share."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer
from rich.console import Console
from rich.table import Table

if TYPE_CHECKING:
    from trustmesh.usage.model import UsageIndex

console = Console()

USAGE_OPTION_HELP = (
    "observed usage from 'trustmesh ingest cloudtrail'; paths whose edges were "
    "used rank higher, and unused grants are removed first"
)


def load_usage(path: Path | None) -> UsageIndex | None:
    """Read a usage index for ``--usage``, turning errors into clean CLI errors."""

    if path is None:
        return None
    from trustmesh.usage.model import UsageIndex

    try:
        return UsageIndex.read(path)
    except FileNotFoundError as exc:
        raise typer.BadParameter(f"usage file not found: {path}") from exc
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        raise typer.BadParameter(f"{path} is not a usage file: {exc}") from exc


def _boto_client(service: str, profile: str | None, region: str | None) -> Any:
    try:
        import boto3
    except ImportError as exc:
        raise typer.BadParameter(
            "reading from S3 or the CloudTrail API needs the 'aws' extra: "
            "pip install 'trustmesh[aws]'"
        ) from exc
    session = boto3.Session(profile_name=profile, region_name=region)
    return session.client(service)


def _counted(
    records: Iterable[dict[str, Any]], counter: list[int]
) -> Iterator[dict[str, Any]]:
    for record in records:
        counter[0] += 1
        yield record


def ingest_cloudtrail(
    files: list[Path] = typer.Option(
        None,
        "--file",
        "-f",
        help="CloudTrail log file or directory (.json, .json.gz, lookup-events output); "
        "repeatable",
    ),
    s3: str = typer.Option(
        None, "--s3", help="read the log objects under s3://bucket/prefix"
    ),
    lookup: bool = typer.Option(
        False,
        "--lookup",
        help="read management events from the CloudTrail LookupEvents API",
    ),
    days: int = typer.Option(
        90, "--days", min=1, max=90, help="with --lookup: how far back"
    ),
    access_advisor: Path = typer.Option(
        None,
        "--access-advisor",
        help="also fold in an IAM service-last-accessed export (service granularity)",
    ),
    environment: Path = typer.Option(
        None,
        "--env",
        help="keep only calls by this environment's identities, keyed by identity id",
    ),
    profile: str = typer.Option(
        None, "--profile", help="AWS profile, for --s3 and --lookup"
    ),
    region: str = typer.Option(
        None, "--region", help="AWS region, for --s3 and --lookup"
    ),
    max_objects: int = typer.Option(
        None, "--max-objects", min=1, help="with --s3: stop after this many log objects"
    ),
    out: Path = typer.Option(
        Path("usage.json"), "--out", "-o", help="where to write the usage index"
    ),
) -> None:
    """Read CloudTrail into a usage index for --usage (read-only).

    The index records who called what and when. ``analyze``, ``check`` and
    ``remediate`` take it with ``--usage``: paths whose edges were used rank higher,
    paths exercised hop by hop (AssumeRole sessions followed in order) rank highest,
    and remediation removes unused grants first.
    """

    import json

    from trustmesh.cli.main import load_environment
    from trustmesh.usage.cloudtrail import (
        build_index,
        records_from_lookup,
        records_from_paths,
        records_from_s3,
    )
    from trustmesh.usage.model import UsageIndex

    if not files and not s3 and not lookup and access_advisor is None:
        raise typer.BadParameter("give --file, --s3, --lookup or --access-advisor")
    env = load_environment(environment) if environment is not None else None

    index = UsageIndex()
    read = [0]
    try:
        if files:
            missing = [str(f) for f in files if not f.exists()]
            if missing:
                raise typer.BadParameter(f"not found: {', '.join(missing)}")
            index = index.merge(
                build_index(
                    _counted(records_from_paths(files), read),
                    env=env,
                    source="files:" + ",".join(f.name for f in files),
                )
            )
        if s3:
            client = _boto_client("s3", profile, region)
            index = index.merge(
                build_index(
                    _counted(records_from_s3(s3, client, max_objects=max_objects), read),
                    env=env,
                    source=s3,
                )
            )
        if lookup:
            client = _boto_client("cloudtrail", profile, region)
            index = index.merge(
                build_index(
                    _counted(records_from_lookup(client, days=days), read),
                    env=env,
                    source=f"lookup:{days}d",
                )
            )
    except typer.BadParameter:
        raise
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise typer.BadParameter(f"could not read CloudTrail: {exc}") from exc
    except Exception as exc:  # credential and permission errors from AWS
        raise typer.BadParameter(f"could not read CloudTrail: {exc}") from exc

    if access_advisor is not None:
        from trustmesh.validate.last_accessed import usage_from_access_advisor

        try:
            export = json.loads(access_advisor.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            raise typer.BadParameter(f"could not read {access_advisor}: {exc}") from exc
        index = index.merge(usage_from_access_advisor(export))

    index.write(out)
    _print_summary(index, read[0])
    console.print(f"wrote {out}")


def _print_summary(index: UsageIndex, read: int) -> None:
    summary = index.summary()
    window = (
        f"{summary['window_start']} to {summary['window_end']}"
        if summary["window_start"]
        else "no events"
    )
    console.print(
        f"Read {read} record(s): {summary['events']} call(s) by "
        f"{summary['principals']} principal(s), {summary['assume_role_calls']} "
        f"AssumeRole call(s), {summary['denied']} denied. Window: {window}."
    )
    records = sorted(
        (r for r in index.records().values() if r.count),
        key=lambda r: (-r.count, r.principal, r.action),
    )
    if records:
        table = Table(title="Most frequent calls")
        table.add_column("principal", style="cyan")
        table.add_column("action", style="yellow")
        table.add_column("calls", justify="right")
        table.add_column("last seen", style="dim")
        for record in records[:10]:
            table.add_row(
                record.principal.split(":")[-1],
                record.action,
                str(record.count),
                f"{record.last_seen:%Y-%m-%d %H:%M}" if record.last_seen else "",
            )
        console.print(table)
