"""``trustmesh query``: who can reach a node, and what a principal can reach."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from trustmesh.graph.model import IdentityGraph
from trustmesh.reach.query import (
    Direction,
    ReachResult,
    reach_to_dict,
    resolve_node,
    run_query,
)

query_app = typer.Typer(
    no_args_is_help=True, help="Reachability queries over the identity graph."
)
console = Console()
FORMATS = ("text", "json", "md")


def answer(
    environment: Path, direction: Direction, node: str
) -> tuple[ReachResult, IdentityGraph]:
    from trustmesh.cli.main import load_environment
    from trustmesh.graph import build_graph
    from trustmesh.reach.analyzer import admin_ids

    env = load_environment(environment)
    graph = build_graph(env)
    admins = admin_ids(env)
    try:
        node_id = resolve_node(graph, node)
    except KeyError as exc:
        raise typer.BadParameter(str(exc.args[0]), param_hint="NODE") from None
    return run_query(graph, direction, node_id, lambda n: n in admins), graph


def _render(result: ReachResult, graph: IdentityGraph, fmt: str) -> None:
    if fmt not in FORMATS:
        raise typer.BadParameter(
            f"choose one of: {', '.join(FORMATS)}", param_hint="--format"
        )
    data = reach_to_dict(result, graph)
    if fmt == "json":
        typer.echo(json.dumps(data, indent=2))
        return
    if fmt == "md":
        typer.echo(_markdown(data))
        return
    _text(data)


def _route(hit: dict[str, Any]) -> str:
    if not hit["via"]:
        return "admin-equivalent: reaches everything" if hit["admin"] else ""
    return " > ".join(
        f"{e['verb'].removeprefix('can-')} {e['dst_label']}" for e in hit["via"]
    )


def _headline(data: dict[str, Any]) -> str:
    who = data["subject_label"]
    if data["direction"] == "who-can-reach":
        return f"{data['count']} principal(s) can reach {who}"
    head = f"{who} can reach {data['count']} node(s)"
    return head + ("; it can become admin-equivalent" if data["admin"] else "")


def _text(data: dict[str, Any]) -> None:
    table = Table(title=_headline(data), title_justify="left")
    table.add_column("node", style="cyan")
    table.add_column("kind")
    table.add_column("hops", justify="right")
    table.add_column("route")
    table.add_column("note", style="yellow")
    for hit in data["hits"]:
        notes = [
            n
            for n in (
                "admin" if hit["admin"] else "",
                hit["sensitivity"] if hit["sensitivity"] != "none" else "",
                "conditional" if hit["conditional"] else "",
            )
            if n
        ]
        table.add_row(
            hit["label"], hit["kind"], str(hit["hops"]), _route(hit), ", ".join(notes)
        )
    if not data["hits"]:
        table.add_row("nothing", "", "", "", "")
    console.print(table)


def _markdown(data: dict[str, Any]) -> str:
    out = [
        f"# {_headline(data)}",
        "",
        "| Node | Kind | Hops | Route | Note |",
        "|---|---|---:|---|---|",
    ]
    for hit in data["hits"]:
        note = ", ".join(
            x
            for x in (
                "admin" if hit["admin"] else "",
                "conditional" if hit["conditional"] else "",
            )
            if x
        )
        out.append(
            f"| `{hit['node_id']}` | {hit['kind']} | {hit['hops']} | {_route(hit)} | {note} |"
        )
    return "\n".join(out) + "\n"


@query_app.command("who-can-reach")
def who_can_reach_command(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    node: str = typer.Argument(..., help="target ARN, or a unique name such as 'admin'"),
    fmt: str = typer.Option("text", "--format", "-f", help="text, json, or md"),
) -> None:
    """Every principal that can reach NODE (reverse reachability)."""

    result, graph = answer(environment, "who-can-reach", node)
    _render(result, graph, fmt)


@query_app.command("what-can")
def what_can_command(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    node: str = typer.Argument(
        ..., help="principal ARN, or a unique name such as 'alice'"
    ),
    fmt: str = typer.Option("text", "--format", "-f", help="text, json, or md"),
) -> None:
    """Every identity NODE can control and resource it can access (forward reachability)."""

    result, graph = answer(environment, "what-can", node)
    _render(result, graph, fmt)
