"""TrustMesh command-line interface.

Phase 0 ships two commands: ``version`` and ``scenarios emit`` (which
materializes the built-in synthetic environments to JSON on disk). Later phases
add ``analyze``, ``remediate``, and ``serve`` against this same app object.
"""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from trustmesh import __version__
from trustmesh.ingest.fixture import dump_environment, load_environment
from trustmesh.ingest.scenarios import BUILDERS

app = typer.Typer(
    add_completion=False,
    help="Graph-based cloud IAM privilege-escalation analyzer.",
    no_args_is_help=True,
)
scenarios_app = typer.Typer(help="Work with the built-in synthetic scenarios.")
app.add_typer(scenarios_app, name="scenarios")
graph_app = typer.Typer(help="Build and export the identity-resource graph.")
app.add_typer(graph_app, name="graph")

console = Console()


@app.command()
def version() -> None:
    """Print the installed TrustMesh version."""

    from trustmesh.policy.matching import backend_name

    console.print(f"trustmesh {__version__}")
    console.print(f"matcher backend: {backend_name()}")


@app.command()
def analyze(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    out: Path = typer.Option(
        None, "--out", "-o", help="write the full analysis JSON to this path"
    ),
) -> None:
    """Find privilege-escalation paths in an environment."""

    import json

    from trustmesh.reach import analyze as run_analysis
    from trustmesh.reach.report import result_to_dict

    env = load_environment(environment)
    result = run_analysis(env)

    table = Table(title=f"Escalation paths in {env.environment_id}")
    table.add_column("source", style="cyan")
    table.add_column("kind")
    table.add_column("target", style="magenta")
    table.add_column("len", justify="right")
    table.add_column("techniques", style="yellow")
    table.add_column("confidence")
    for path in result.escalation_paths:
        table.add_row(
            path.source_id.split("/")[-1],
            path.kind.value,
            path.target_id.split("/")[-1],
            str(path.length),
            ", ".join(path.technique_ids),
            "conditional" if path.conditional else "proven",
        )
    console.print(table)
    console.print(
        f"{len(result.escalation_paths)} escalation paths, "
        f"{len(result.sensitive_access)} sensitive-resource findings"
    )

    if out is not None:
        out.write_text(json.dumps(result_to_dict(result), indent=2), encoding="utf-8")
        console.print(f"wrote {out}")


@graph_app.command("build")
def graph_build(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    out: Path = typer.Option(
        None, "--out", "-o", help="write graphology JSON to this path"
    ),
) -> None:
    """Build the graph for an environment and print a summary."""

    import json

    from trustmesh.graph import build_graph, to_graphology

    env = load_environment(environment)
    graph = build_graph(env)

    table = Table(title=f"Graph for {env.environment_id}")
    table.add_column("metric", style="cyan")
    table.add_column("value", justify="right")
    table.add_row("nodes", str(graph.node_count))
    table.add_row("edges", str(graph.edge_count))
    table.add_row("identities", str(len(graph.identities())))
    table.add_row("resources", str(len(graph.resources())))
    console.print(table)

    if out is not None:
        out.write_text(json.dumps(to_graphology(graph), indent=2), encoding="utf-8")
        console.print(f"wrote {out}")


@scenarios_app.command("list")
def scenarios_list() -> None:
    """List the built-in synthetic scenarios."""

    table = Table(title="Built-in scenarios")
    table.add_column("name", style="cyan")
    for name in sorted(BUILDERS):
        table.add_row(name)
    console.print(table)


@scenarios_app.command("emit")
def scenarios_emit(
    out_dir: Path = typer.Option(
        Path("scenarios"),
        "--out-dir",
        "-o",
        help="directory to write scenario environment JSON into",
    ),
    name: str = typer.Option(
        "all", "--name", "-n", help="scenario name, or 'all' for every scenario"
    ),
) -> None:
    """Materialize built-in scenarios to IR-shaped JSON files."""

    targets = sorted(BUILDERS) if name == "all" else [name]
    for target in targets:
        builder = BUILDERS.get(target)
        if builder is None:
            raise typer.BadParameter(f"unknown scenario: {target}")
        environment = builder()
        scenario_dir = out_dir / target
        scenario_dir.mkdir(parents=True, exist_ok=True)
        path = scenario_dir / "environment.json"
        dump_environment(environment, path)
        console.print(f"wrote {path}")


if __name__ == "__main__":
    app()
