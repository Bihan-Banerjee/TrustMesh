"""CLI for Kubernetes RBAC scans and cross-cloud federated analysis."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

import typer
from rich.console import Console
from rich.table import Table

if TYPE_CHECKING:
    from trustmesh.usage.model import UsageIndex

console = Console()

FEDERATE_HELP = (
    "another export to analyze together with ENVIRONMENT, joined by workload identity "
    "(EKS IRSA, Pod Identity, aws-auth and access entries; GKE; AKS). Repeatable. "
    "The cloud of each file is detected from its shape."
)


def _read(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise typer.BadParameter(f"file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise typer.BadParameter(f"{path} is not valid JSON: {exc.msg}") from exc


def k8s_command(
    export: Path = typer.Argument(
        ...,
        help=(
            "a 'kubectl get serviceaccounts,roles,clusterroles,rolebindings,"
            "clusterrolebindings,pods,configmaps -A -o json' export"
        ),
    ),
    cluster: str = typer.Option(
        None,
        "--cluster",
        help="cluster name for node ids (default: cluster.name or 'cluster')",
    ),
    out: Path = typer.Option(
        None, "--out", "-o", help="write the scored findings JSON to this path"
    ),
    explain: bool = typer.Option(
        False, "--explain", help="print the narrative for each finding"
    ),
    sarif: Path = typer.Option(None, "--sarif", help="write a SARIF 2.1.0 report"),
    fail_on: str = typer.Option(
        "none", "--fail-on", help="exit non-zero on findings at or above this severity"
    ),
) -> None:
    """Analyze a Kubernetes RBAC export for privilege-escalation paths."""

    from trustmesh.cli.main import _render_cloud_findings
    from trustmesh.k8s import analyze_k8s, score_k8s

    data = _read(export)
    env, _, _ = analyze_k8s(data, cluster=cluster)
    names = {i.identity_id: i.name for i in env.identities}
    result, scored = score_k8s(data, cluster=cluster)
    _render_cloud_findings(
        "Kubernetes",
        result.environment_id,
        list(scored),
        names,
        out=out,
        explain=explain,
        sarif=sarif,
        fail_on=fail_on,
    )


def _short(node_id: str) -> str:
    if node_id.startswith("k8s:"):
        _, cluster, _, rest = node_id.split(":", 3)
        return f"{cluster}:{rest}"
    return node_id.split("/")[-1] if node_id.startswith("arn:") else node_id


def analyze_federated(
    paths: list[Path],
    *,
    out: Path | None,
    explain: bool,
    usage: UsageIndex | None,
) -> None:
    """``trustmesh analyze ENV --federate FILE ...``: one graph across clouds."""

    from trustmesh.federate import crosses_boundary, federate
    from trustmesh.reach.report import scored_findings_to_dict
    from trustmesh.risk import score_severity_counts
    from trustmesh.risk.scoring import score_paths

    try:
        analysis = federate([_read(p) for p in paths])
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    scored = score_paths(
        analysis.graph,
        analysis.env,
        analysis.result,
        analysis.admin.__contains__,
        usage=usage,
    )

    table = Table(title=f"Federated escalation findings ({', '.join(analysis.sources)})")
    table.add_column("id", style="dim")
    table.add_column("risk", justify="right", style="bold")
    table.add_column("severity")
    table.add_column("source", style="cyan")
    table.add_column("target", style="magenta")
    table.add_column("techniques", style="yellow")
    table.add_column("cross", justify="center")
    for item in scored:
        table.add_row(
            item.path.finding_id(),
            f"{item.risk_score:.1f}",
            item.severity.value,
            _short(item.path.source_id),
            _short(item.path.target_id),
            ", ".join(item.path.technique_ids),
            "yes" if crosses_boundary(item.path.edges) else "",
        )
    console.print(table)
    crossing = sum(1 for s in scored if crosses_boundary(s.path.edges))
    bridges = ", ".join(f"{k}: {v}" for k, v in sorted(analysis.bridges.counts.items()))
    counts = score_severity_counts(scored)
    summary = ", ".join(f"{level}: {counts[level]}" for level in counts if counts[level])
    console.print(
        f"{len(scored)} escalation findings ({summary or 'none'}); "
        f"{crossing} cross a cloud or cluster boundary. Bridges: {bridges or 'none'}."
    )
    if explain:
        for item in scored:
            console.print()
            console.print(
                f"[bold]{item.severity.value.upper()} ({item.risk_score:.1f})[/bold] "
                f"[dim]{item.path.finding_id()}[/dim]"
            )
            console.print(item.narrative)
    if out is not None:
        payload = scored_findings_to_dict(analysis.env.environment_id, scored)
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        console.print(f"wrote {out}")
