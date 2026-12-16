"""Static views for terminals, pipes, and CI logs: dashboard, paths, graph ascii.

Each takes ``--format text|json|md``. ``text`` is a Rich layout (plain when piped),
``json`` is machine-readable, and ``md`` pastes into a pull request or ticket.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from trustmesh.views import (
    SEVERITIES,
    Finding,
    ReportView,
    build_view,
    dashboard_data,
    dashboard_markdown,
    finding_data,
    layered_paths,
    paths_markdown,
    statement_lines,
)

FORMATS = ("text", "json", "md")
SEVERITY_STYLE = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
}

console = Console()


def _format(value: str) -> str:
    if value not in FORMATS:
        raise typer.BadParameter(
            f"choose one of: {', '.join(FORMATS)}", param_hint="--format"
        )
    return value


def load_view(environment: Path) -> ReportView:
    from trustmesh.cli.main import load_environment
    from trustmesh.reporting import build_report
    from trustmesh.suppress import SuppressionError, discover

    # The same .trustmesh.yml that `trustmesh check` honors, if there is one here.
    try:
        suppressions = discover(None, disabled=False)
    except SuppressionError as exc:
        raise typer.BadParameter(str(exc)) from None
    return build_view(build_report(load_environment(environment), suppressions))


def _emit(text: str) -> None:
    # Plain output for json and md: no Rich markup, wrapping, or highlighting.
    typer.echo(text, nl=not text.endswith("\n"))


def dashboard_command(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    top: int = typer.Option(5, "--top", help="how many top paths to list"),
    fmt: str = typer.Option("text", "--format", "-f", help="text, json, or md"),
) -> None:
    """One screen: severity counts, top paths, sensitive access, remediation."""

    _format(fmt)
    view = load_view(environment)
    if fmt == "json":
        _emit(json.dumps(dashboard_data(view, top), indent=2))
        return
    if fmt == "md":
        _emit(dashboard_markdown(view, top))
        return
    console.print(dashboard_renderable(view, top))


def _severity_bar(view: ReportView) -> Text:
    text = Text()
    for level in SEVERITIES:
        count = view.severity_counts[level]
        text.append(f" {count} {level} ", style=SEVERITY_STYLE[level] if count else "dim")
        text.append(" ")
    return text


def dashboard_renderable(view: ReportView, top: int) -> Group:
    paths = Table(expand=True, box=None, pad_edge=False)
    paths.add_column("risk", justify="right", style="bold", width=5)
    paths.add_column("severity", width=9)
    paths.add_column("from", style="cyan", ratio=2)
    paths.add_column("to", style="magenta", ratio=2)
    paths.add_column("how", ratio=3)
    paths.add_column("id", style="dim", width=13)
    for f in view.findings[:top]:
        paths.add_row(
            f"{f.risk:.0f}",
            Text(f.severity, style=SEVERITY_STYLE.get(f.severity, "")),
            view.name_of(f.source),
            view.name_of(f.target),
            " > ".join(s.verb_label for s in f.steps)
            + (" (conditional)" if f.conditional else ""),
            f.id,
        )
    if not view.findings:
        paths.add_row("", "", "No attack paths.", "", "", "")

    sensitive = Table(expand=True, box=None, pad_edge=False)
    sensitive.add_column("principal", style="cyan")
    sensitive.add_column("resource")
    sensitive.add_column("sensitivity", style="yellow")
    for s in view.sensitive[:top]:
        sensitive.add_row(view.name_of(s.source), view.name_of(s.resource), s.sensitivity)
    if len(view.sensitive) > top:
        sensitive.add_row(f"... {len(view.sensitive) - top} more", "", "")
    if not view.sensitive:
        sensitive.add_row("None.", "", "")

    fix = Text()
    fix.append(f"{view.initial_paths}", style="bold red")
    fix.append(" paths now, ")
    fix.append(f"{view.final_paths}", style="bold green")
    fix.append(
        f" after {len(view.edits)} edit{'s' if len(view.edits) != 1 else ''} "
        f"({view.reduction_pct:.0f}% fewer)\n"
    )
    for i, edit in enumerate(view.edits[:top], 1):
        fix.append(f"{i}. {edit.description}\n", style="dim")

    head = Text()
    head.append(f"{view.name}", style="bold")
    head.append(f"  {len(view.findings)} attack paths  ")
    if view.suppressed_count:
        head.append(f"({view.suppressed_count} suppressed)  ", style="dim")
    head.append_text(_severity_bar(view))
    return Group(
        Panel(head, title="TrustMesh", title_align="left"),
        Panel(
            paths, title=f"Top {min(top, len(view.findings))} paths", title_align="left"
        ),
        Panel(sensitive, title="Sensitive access", title_align="left"),
        Panel(fix, title="Remediation", title_align="left"),
    )


def paths_command(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    finding: str = typer.Option(None, "--id", help="show one finding (its tm-... id)"),
    severity: str = typer.Option(
        None,
        "--severity",
        help="only this severity or worse: critical, high, medium, low",
    ),
    fmt: str = typer.Option("text", "--format", "-f", help="text, json, or md"),
) -> None:
    """Each attack chain as a tree: steps, edge verbs, and the granting statements."""

    _format(fmt)
    view = load_view(environment)
    chosen = _select(view, finding, severity)
    if fmt == "json":
        _emit(json.dumps([finding_data(view, f) for f in chosen], indent=2))
        return
    if fmt == "md":
        _emit(paths_markdown(view, chosen))
        return
    if not chosen:
        console.print("No attack paths.")
        return
    for f in chosen:
        console.print(path_tree(view, f))
        console.print()


def _select(view: ReportView, finding: str | None, severity: str | None) -> list[Finding]:
    if finding:
        try:
            return [view.finding(finding)]
        except KeyError:
            known = ", ".join(f.id for f in view.findings[:12]) or "none"
            raise typer.BadParameter(
                f"no finding {finding!r}; findings: {known}", param_hint="--id"
            ) from None
    if severity:
        if severity not in SEVERITIES:
            raise typer.BadParameter(
                f"choose one of: {', '.join(SEVERITIES)}", param_hint="--severity"
            )
        limit = SEVERITIES.index(severity)
        return [f for f in view.findings if SEVERITIES.index(f.severity) <= limit]
    return list(view.findings)


def path_tree(view: ReportView, f: Finding) -> Tree:
    title = Text()
    title.append(
        f"{f.severity.upper()} {f.risk:.0f}", style=SEVERITY_STYLE.get(f.severity, "")
    )
    title.append(f"  {f.id}  ", style="dim")
    title.append(view.name_of(f.source), style="cyan")
    title.append(" reaches ")
    title.append(view.name_of(f.target), style="magenta")
    title.append(f"  ({f.kind}; {', '.join(f.techniques)})", style="dim")
    tree = Tree(title)
    node = tree
    for i, s in enumerate(f.steps, 1):
        label = Text()
        label.append(f"{i}. ")
        label.append(view.name_of(s.src), style="cyan")
        label.append(f" --{s.verb_label}--> ", style="bold")
        label.append(view.name_of(s.dst), style="magenta")
        label.append(f"  {s.action}", style="yellow")
        if s.conditional:
            label.append("  conditional", style="bold yellow")
        node = node.add(label)
        for g in s.grants:
            node.add(Text(f"granted by {g.key} ({g.kind})", style="dim"))
        for c in s.conditions:
            node.add(Text(f"only if {c}", style="yellow"))
    return tree


def graph_ascii_command(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    width: int = typer.Option(120, "--width", help="cut lines at this many characters"),
    fmt: str = typer.Option("text", "--format", "-f", help="text, json, or md"),
) -> None:
    """Attack paths as a 2D layered diagram in plain ASCII, safe in any log."""

    _format(fmt)
    if width < 40:
        raise typer.BadParameter("use at least 40", param_hint="--width")
    view = load_view(environment)
    diagram = layered_paths(view, width=width)
    if fmt == "json":
        payload: dict[str, Any] = {
            "environment_id": view.environment_id,
            "diagram": diagram.splitlines(),
            "paths": [finding_data(view, f) for f in view.findings],
        }
        _emit(json.dumps(payload, indent=2))
        return
    if fmt == "md":
        _emit(f"# Attack paths in {view.name}\n\n```\n{diagram}\n```\n")
        return
    _emit(diagram)


def statement_text(statement: dict[str, Any] | None) -> str:
    return "\n".join(statement_lines(statement))


def tui_command(
    environment: Path = typer.Argument(
        None, help="path to an IR-shaped environment JSON file (or use --api and --env)"
    ),
    api: str = typer.Option(None, "--api", help="base URL of a running TrustMesh API"),
    env_id: str = typer.Option(None, "--env", help="environment id on the API"),
    api_key: str = typer.Option(
        None,
        "--api-key",
        envvar="TRUSTMESH_API_KEY",
        help="API key for --api (prefer the TRUSTMESH_API_KEY environment variable)",
        show_default=False,
    ),
    renderer: str = typer.Option(
        "halfblock", "--renderer", help="halfblock, braille, or ascii"
    ),
    scenario: str = typer.Option(
        None,
        "--timeline",
        help="scenario history for the timeline view (default: the env id)",
    ),
) -> None:
    """Explore findings, attack paths, the 3D graph, and remediation interactively."""

    from trustmesh.render3d.detect import color_mode

    try:
        from trustmesh.tui.app import TrustMeshApp
        from trustmesh.tui.canvas import TUI_RENDERERS
        from trustmesh.tui.source import ApiSource, FileSource, Source, SourceError
    except ModuleNotFoundError as exc:
        raise typer.BadParameter(
            f"the terminal UI needs the tui extra ({exc.name} is missing): "
            "pip install 'trustmesh[tui]'"
        ) from None

    if renderer not in TUI_RENDERERS:
        raise typer.BadParameter(
            f"choose one of: {', '.join(TUI_RENDERERS)}", param_hint="--renderer"
        )
    source: Source
    try:
        if api:
            if environment is not None:
                raise typer.BadParameter("pass a file or --api, not both")
            if not env_id:
                raise typer.BadParameter(
                    "--api needs --env <environment id>", param_hint="--env"
                )
            source = ApiSource(api, env_id, api_key)
        elif environment is not None:
            source = FileSource(environment)
        else:
            raise typer.BadParameter("pass an environment file, or --api URL --env ID")
        view = build_view(source.report())
    except SourceError as exc:
        raise typer.BadParameter(str(exc)) from None

    import os
    import sys

    timeline = source.timeline(scenario or view.environment_id)
    color = color_mode(os.environ, sys.stdout.isatty())
    TrustMeshApp(
        source,
        view,
        timeline=timeline,
        renderer=renderer,
        color="truecolor" if color == "none" else color,
    ).run()
