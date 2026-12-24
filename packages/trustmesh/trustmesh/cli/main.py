"""TrustMesh command-line interface.

Phase 0 ships two commands: ``version`` and ``scenarios emit`` (which
materializes the built-in synthetic environments to JSON on disk). Later phases
add ``analyze``, ``remediate``, and ``serve`` against this same app object.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from trustmesh import __version__
from trustmesh.cli.catalog import catalog_app
from trustmesh.cli.db import db_app
from trustmesh.cli.export import compliance_command, export_command
from trustmesh.cli.federation import FEDERATE_HELP, analyze_federated, k8s_command
from trustmesh.cli.github import github_app
from trustmesh.cli.iac import iac_app
from trustmesh.cli.keys import keys_app
from trustmesh.cli.query import query_app
from trustmesh.cli.schedule import integrations_app, schedule_app
from trustmesh.cli.usage import USAGE_OPTION_HELP, ingest_cloudtrail, load_usage
from trustmesh.cli.worker import queue_app

if TYPE_CHECKING:
    from collections.abc import Callable

    from trustmesh.remediate.model import RemediationPlan
    from trustmesh.risk.model import ScoredPath
    from trustmesh.suppress import Suppressions
    from trustmesh.usage.model import UsageIndex
from trustmesh.cli.worker import worker as worker_command
from trustmesh.ingest.fixture import dump_environment
from trustmesh.ingest.fixture import load_environment as _load_environment
from trustmesh.ingest.scenarios import BUILDERS
from trustmesh.ir.models import Environment

app = typer.Typer(
    add_completion=False,
    help="Graph-based cloud IAM privilege-escalation analyzer.",
    no_args_is_help=True,
)
scenarios_app = typer.Typer(help="Work with the built-in synthetic scenarios.")
app.add_typer(scenarios_app, name="scenarios")
graph_app = typer.Typer(help="Build and export the identity-resource graph.")
app.add_typer(graph_app, name="graph")
ingest_app = typer.Typer(help="Read live cloud configuration into an environment.")
app.add_typer(ingest_app, name="ingest")
ingest_app.command("cloudtrail")(ingest_cloudtrail)
app.add_typer(keys_app, name="keys")
app.add_typer(queue_app, name="queue")
app.add_typer(db_app, name="db")
app.add_typer(query_app, name="query")
app.add_typer(catalog_app, name="catalog")
app.add_typer(iac_app, name="iac")
app.add_typer(github_app, name="github")
app.add_typer(schedule_app, name="schedule")
app.add_typer(integrations_app, name="integrations")
app.command("worker")(worker_command)
app.command("k8s")(k8s_command)
app.command("export")(export_command)
app.command("compliance")(compliance_command)

console = Console()


def load_environment(path: Path) -> Environment:
    """Load an environment file, turning I/O and schema errors into clean CLI errors."""

    try:
        return _load_environment(path)
    except FileNotFoundError as exc:
        raise typer.BadParameter(f"environment file not found: {path}") from exc
    except ValidationError as exc:
        error_count = len(exc.errors())
        raise typer.BadParameter(
            f"{path} is not a valid environment: {error_count} schema "
            f"error(s). Run 'trustmesh scenarios emit' for a valid example."
        ) from exc
    except OSError as exc:
        raise typer.BadParameter(f"could not read {path}: {exc}") from exc


@app.command()
def version() -> None:
    """Print the installed TrustMesh version."""

    from trustmesh.policy.matching import backend_name

    console.print(f"trustmesh {__version__}")
    console.print(f"matcher backend: {backend_name()}")


_DOCTOR_STYLES = {"ok": "green", "info": "dim", "warn": "yellow", "fail": "red"}


@app.command()
def doctor(
    as_json: bool = typer.Option(False, "--json", help="print the checks as JSON"),
    strict: bool = typer.Option(
        False, "--strict", help="also exit 1 on warnings, not only on failures"
    ),
) -> None:
    """Check the installation, configuration, connectivity, and terminal.

    Reports the version, matcher backend, installed extras, the bundled web
    console, the TRUSTMESH_* settings, the database schema, Redis, API keys,
    tracing, and what the terminal can display. Changes nothing. Exits 1 if any
    check fails (with --strict, also on warnings).
    """

    import json

    from rich.markup import escape

    from trustmesh.doctor import exit_code, run_checks

    checks = run_checks()
    if as_json:
        payload = {
            "version": __version__,
            "ok": exit_code(checks) == 0,
            "checks": [check.as_dict() for check in checks],
        }
        typer.echo(json.dumps(payload, indent=2))
    else:
        table = Table(title=f"trustmesh doctor ({__version__})", show_lines=False)
        table.add_column("section", style="bold")
        table.add_column("check")
        table.add_column("status")
        table.add_column("detail", overflow="fold")
        previous = None
        for check in checks:
            style = _DOCTOR_STYLES[check.status]
            table.add_row(
                check.section if check.section != previous else "",
                check.name,
                f"[{style}]{check.status}[/{style}]",
                escape(check.detail),
            )
            previous = check.section
        console.print(table)
        counts = {s: sum(c.status == s for c in checks) for s in ("fail", "warn")}
        console.print(f"{counts['fail']} failed, {counts['warn']} warning(s)")
    raise typer.Exit(code=exit_code(checks, strict=strict))


@app.command()
def analyze(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    out: Path = typer.Option(
        None, "--out", "-o", help="write the scored findings JSON to this path"
    ),
    explain: bool = typer.Option(
        False, "--explain", help="print the human-readable narrative for each finding"
    ),
    usage_file: Path = typer.Option(None, "--usage", help=USAGE_OPTION_HELP),
    federate_files: list[Path] = typer.Option(
        None, "--federate", help=FEDERATE_HELP, show_default=False
    ),
) -> None:
    """Find, score, and explain privilege-escalation paths in an environment."""

    import json

    from trustmesh.reach.report import scored_findings_to_dict
    from trustmesh.risk import score_environment, score_severity_counts

    usage = load_usage(usage_file)
    if federate_files:
        analyze_federated(
            [environment, *federate_files], out=out, explain=explain, usage=usage
        )
        return
    env = load_environment(environment)
    result, scored = score_environment(env, usage=usage)

    table = Table(title=f"Escalation findings in {env.environment_id}")
    table.add_column("id", style="dim")
    table.add_column("risk", justify="right", style="bold")
    table.add_column("severity")
    table.add_column("conf", justify="right")
    table.add_column("source", style="cyan")
    table.add_column("target", style="magenta")
    table.add_column("techniques", style="yellow")
    if usage is not None:
        table.add_column("usage", style="green")
    for item in scored:
        row = [
            item.path.finding_id(),
            f"{item.risk_score:.1f}",
            item.severity.value,
            f"{item.confidence:.2f}",
            item.path.source_id.split("/")[-1],
            item.path.target_id.split("/")[-1],
            ", ".join(item.path.technique_ids),
        ]
        if usage is not None:
            row.append(item.usage.label() if item.usage is not None else "-")
        table.add_row(*row)
    console.print(table)
    if usage is not None:
        window = usage.summary()
        exercised = sum(1 for s in scored if s.usage is not None and s.usage.exercised)
        console.print(
            f"Usage window {window['window_start'] or '?'} to "
            f"{window['window_end'] or '?'}: {exercised} path(s) exercised end to end."
        )

    counts = score_severity_counts(scored)
    summary = ", ".join(f"{level}: {counts[level]}" for level in counts if counts[level])
    console.print(
        f"{len(scored)} escalation findings ({summary or 'none'}); "
        f"{len(result.sensitive_access)} sensitive-resource findings"
    )

    if explain:
        for item in scored:
            console.print()
            console.print(
                f"[bold]{item.severity.value.upper()} ({item.risk_score:.1f})[/bold] "
                f"[dim]{item.path.finding_id()}[/dim]"
            )
            console.print(item.narrative)
    else:
        console.print(
            "[dim]Run 'trustmesh explain <env> <id>' for the full "
            "step-by-step provenance of a finding.[/dim]"
        )

    if out is not None:
        payload = scored_findings_to_dict(env.environment_id, scored)
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        console.print(f"wrote {out}")


@app.command()
def explain(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    finding_id: str = typer.Argument(
        None,
        help="finding id from 'trustmesh analyze' (a prefix is enough); "
        "omit to list every finding id",
    ),
) -> None:
    """Print the deterministic step-by-step narrative for one finding."""

    from trustmesh.risk import score_environment

    env = load_environment(environment)
    _, scored = score_environment(env)

    if not scored:
        console.print("[yellow]No escalation findings in this environment.[/yellow]")
        return

    if finding_id is None:
        table = Table(title=f"Findings in {env.environment_id}")
        table.add_column("id", style="cyan")
        table.add_column("risk", justify="right", style="bold")
        table.add_column("severity")
        table.add_column("source")
        table.add_column("target")
        for item in scored:
            table.add_row(
                item.path.finding_id(),
                f"{item.risk_score:.1f}",
                item.severity.value,
                item.path.source_id.split("/")[-1],
                item.path.target_id.split("/")[-1],
            )
        console.print(table)
        console.print(
            "[dim]Pass one of these ids (or a unique prefix) to see its "
            "full provenance.[/dim]"
        )
        return

    needle = finding_id.lower()
    hits = [s for s in scored if s.path.finding_id().lower().startswith(needle)]
    if not hits:
        raise typer.BadParameter(
            f"no finding matches id '{finding_id}'. "
            f"Run 'trustmesh explain {environment}' to list all ids."
        )
    if len(hits) > 1:
        ids = ", ".join(sorted(s.path.finding_id() for s in hits))
        raise typer.BadParameter(f"id '{finding_id}' is ambiguous; it matches: {ids}")

    item = hits[0]
    fid = item.path.finding_id()
    console.print(
        f"[bold]{item.severity.value.upper()}[/bold] "
        f"risk {item.risk_score:.1f}, confidence {item.confidence:.2f} "
        f"[dim]({fid})[/dim]"
    )
    console.print()
    console.print(item.narrative)
    console.print()

    steps = Table(title="Provenance chain")
    steps.add_column("#", justify="right", style="dim")
    steps.add_column("verb", style="cyan")
    steps.add_column("from")
    steps.add_column("to", style="magenta")
    steps.add_column("action", style="yellow")
    steps.add_column("granted by", style="dim")
    for index, edge in enumerate(item.path.edges, start=1):
        grants = (
            "; ".join(f"{ref.policy_id}#{ref.sid}" for ref in edge.granted_by)
            or "(derived)"
        )
        steps.add_row(
            str(index),
            edge.verb.value,
            edge.src.split("/")[-1],
            edge.dst.split("/")[-1],
            edge.action,
            grants,
        )
    console.print(steps)


_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@app.command()
def check(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    baseline: Path = typer.Option(
        None,
        "--baseline",
        help="a prior environment JSON; the gate then fails only on NEW paths",
    ),
    fail_on: str = typer.Option(
        "critical",
        "--fail-on",
        help="fail if any finding is at or above this severity "
        "(critical|high|medium|low|none)",
    ),
    summary: Path = typer.Option(
        None,
        "--summary",
        help="write the result as Markdown (for a PR comment or job summary)",
    ),
    sarif: Path = typer.Option(
        None, "--sarif", help="write a SARIF 2.1.0 report to this path"
    ),
    suppressions_file: Path = typer.Option(
        None,
        "--suppressions",
        help="suppressions file (default: .trustmesh.yml in this directory, if any)",
    ),
    no_suppressions: bool = typer.Option(
        False, "--no-suppressions", help="ignore every suppression"
    ),
    usage_file: Path = typer.Option(None, "--usage", help=USAGE_OPTION_HELP),
) -> None:
    """CI gate: fail the build on new or high-severity escalation paths.

    Findings an active suppression accepts (see ``.trustmesh.yml``) never fail the
    gate; expired suppressions stop applying and are reported.
    """

    suppressions = _suppressions(suppressions_file, no_suppressions)
    env = load_environment(environment)
    base_env = load_environment(baseline) if baseline is not None else None
    run_gate(
        env,
        base_env=base_env,
        base_label=baseline.name if baseline is not None else "",
        fail_on=fail_on,
        sarif=sarif,
        suppressions=suppressions,
        summary=summary,
        usage=load_usage(usage_file),
    )


def run_gate(
    env: Environment,
    *,
    base_env: Environment | None,
    base_label: str,
    fail_on: str,
    sarif: Path | None,
    suppressions: Suppressions | None,
    locations: Callable[[ScoredPath], tuple[str, int] | None] | None = None,
    summary: Path | None = None,
    usage: UsageIndex | None = None,
) -> None:
    """The policy gate shared by ``check`` and ``iac``: print, write SARIF, exit 1 on failure.

    ``summary`` writes the result as Markdown, for a pull-request comment or the
    GitHub job summary. ``usage`` scores against observed CloudTrail usage, so a
    used path can cross the threshold that its static score would not.
    """

    import json

    from trustmesh.formats import findings_to_sarif
    from trustmesh.risk import score_environment
    from trustmesh.suppress import apply as apply_suppressions
    from trustmesh.suppress import summarize as summarize_suppressions

    fail_on = fail_on.lower()
    if fail_on not in {*_SEVERITY_RANK, "none"}:
        raise typer.BadParameter("--fail-on must be critical|high|medium|low|none")

    _, all_scored = score_environment(env, usage=usage)
    applied = apply_suppressions(all_scored, suppressions)
    scored = applied.kept

    new_findings = []
    if base_env is not None:
        _, base_scored = score_environment(base_env)
        base_fps = {s.path.fingerprint() for s in base_scored}
        new_findings = [s for s in scored if s.path.fingerprint() not in base_fps]

    threshold = _SEVERITY_RANK.get(fail_on, 99) if fail_on != "none" else 99
    over_threshold = [s for s in scored if _SEVERITY_RANK[s.severity.value] >= threshold]

    located: dict[str, tuple[str, int]] = {}
    if locations is not None:
        for item in all_scored:
            where = locations(item)
            if where is not None:
                located[item.path.fingerprint()] = where

    if sarif is not None:
        sarif.write_text(
            json.dumps(
                findings_to_sarif(
                    env.environment_id,
                    all_scored,
                    suppressed={s.path.fingerprint(): r for s, r in applied.suppressed},
                    locations=located or None,
                ),
                indent=2,
            ),
            encoding="utf-8",
        )
        console.print(f"wrote {sarif}")

    console.print(
        f"{len(scored)} escalation findings in {env.environment_id} "
        f"({len(over_threshold)} at or above {fail_on})."
    )
    for line in summarize_suppressions(applied):
        console.print(
            f"[dim]{line}[/dim]" if line.startswith("  ") else f"[yellow]{line}[/yellow]"
        )
    if base_env is not None:
        console.print(f"{len(new_findings)} new since baseline {base_label}.")
        for item in new_findings:
            where = located.get(item.path.fingerprint())
            at = f" at {where[0]}:{where[1]}" if where else ""
            console.print(
                f"  [red]NEW[/red] {item.severity.value} "
                f"{item.path.source_id.split('/')[-1]} -> "
                f"{item.path.target_id.split('/')[-1]} [dim]{item.path.finding_id()}{at}[/dim]"
            )
    elif located:
        for item in scored:
            where = located.get(item.path.fingerprint())
            if where is not None:
                console.print(
                    f"  {item.severity.value} {item.path.source_id.split('/')[-1]} -> "
                    f"{item.path.target_id.split('/')[-1]} [dim]{where[0]}:{where[1]}[/dim]"
                )

    gate_failed = bool(new_findings) or (fail_on != "none" and bool(over_threshold))
    reason = (
        "new escalation paths introduced"
        if new_findings
        else f"findings at or above {fail_on}"
    )
    if summary is not None:
        from trustmesh.github.summary import gate_summary

        summary.write_text(
            gate_summary(
                env.environment_id,
                scored,
                fail_on=fail_on,
                failed=gate_failed,
                reason=reason,
                new=new_findings if base_env is not None else None,
                baseline_label=base_label,
                located=located,
                suppressed=len(applied.suppressed),
            ),
            encoding="utf-8",
        )
        console.print(f"wrote {summary}")
    if gate_failed:
        console.print(f"[bold red]POLICY GATE FAILED: {reason}.[/bold red]")
        raise typer.Exit(code=1)
    console.print("[bold green]POLICY GATE PASSED.[/bold green]")


@app.command()
def why(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    principal: str = typer.Argument(..., help="principal id (ARN) or name"),
    action: str = typer.Argument(..., help="action to test, e.g. s3:GetObject"),
    resource: str = typer.Argument("*", help="target resource ARN (default: *)"),
) -> None:
    """Explain whether a principal may perform an action, and which rule decides."""

    from trustmesh.graph.builder import principal_context
    from trustmesh.narrative.explain import narrate_decision
    from trustmesh.policy.evaluator import DecisionEffect, evaluate

    env = load_environment(environment)
    identity = env.identity_by_id(principal)
    if identity is None:
        matches = [i for i in env.identities if i.name == principal]
        if len(matches) == 1:
            identity = matches[0]
        elif len(matches) > 1:
            ids = ", ".join(i.identity_id for i in matches)
            raise typer.BadParameter(f"'{principal}' is ambiguous; matches: {ids}")
        else:
            raise typer.BadParameter(f"no principal with id or name '{principal}'")

    decision = evaluate(env, identity, action, resource, principal_context(env, identity))
    color = {
        DecisionEffect.ALLOWED: "green",
        DecisionEffect.EXPLICIT_DENY: "red",
        DecisionEffect.IMPLICIT_DENY: "yellow",
    }[decision.effect]
    console.print(f"[{color}]{decision.effect.value.upper()}[/{color}]")
    console.print(narrate_decision(env, identity, action, resource, decision))

    refs = decision.allow_refs or decision.deny_refs
    if refs:
        table = Table(title="Governing statements")
        table.add_column("policy", style="cyan")
        table.add_column("sid")
        table.add_column("kind", style="dim")
        for ref in refs:
            table.add_row(ref.policy_id, ref.sid, ref.kind)
        console.print(table)


def _suppressions(explicit: Path | None, disabled: bool) -> Suppressions | None:
    """Load suppressions for a command; a bad file is a usage error, not a crash."""

    from trustmesh.suppress import SuppressionError, discover

    try:
        return discover(explicit, disabled)
    except SuppressionError as exc:
        raise typer.BadParameter(str(exc), param_hint="--suppressions") from None


def _load_json(path: Path) -> dict[str, object]:
    import json

    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError as exc:
        raise typer.BadParameter(f"file not found: {path}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise typer.BadParameter(f"could not read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise typer.BadParameter(f"{path} must contain a JSON object")
    return data


@app.command()
def validate(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    access_analyzer: Path = typer.Option(
        None, "--access-analyzer", help="IAM Access Analyzer list-findings export JSON"
    ),
    last_accessed: Path = typer.Option(
        None, "--last-accessed", help="IAM service-last-accessed export JSON"
    ),
    window_days: int = typer.Option(
        90, "--window-days", help="a service unused within this window is flagged"
    ),
) -> None:
    """Cross-validate findings against Access Analyzer and last-accessed data."""

    from trustmesh.validate import reconcile_external_access, unused_permissions

    if access_analyzer is None and last_accessed is None:
        raise typer.BadParameter(
            "provide --access-analyzer and/or --last-accessed to validate against"
        )

    env = load_environment(environment)

    if access_analyzer is not None:
        rec = reconcile_external_access(env, _load_json(access_analyzer))
        table = Table(title="External-access reconciliation vs Access Analyzer")
        table.add_column("agreement", justify="right", style="bold")
        table.add_column("both flag", justify="right", style="green")
        table.add_column("analyzer only", justify="right", style="yellow")
        table.add_column("trustmesh only", justify="right", style="cyan")
        table.add_row(
            f"{rec.agreement_rate * 100:.0f}%",
            str(len(rec.agreed)),
            str(len(rec.analyzer_only)),
            str(len(rec.trustmesh_only)),
        )
        console.print(table)
        for arn in rec.analyzer_only:
            console.print(
                f"[yellow]analyzer only (possible coverage gap): {arn}[/yellow]"
            )
        for arn in rec.trustmesh_only:
            console.print(f"[cyan]trustmesh only (verify intent): {arn}[/cyan]")

    if last_accessed is not None:
        rows = unused_permissions(
            _load_json(last_accessed), env=env, window_days=window_days
        )
        table = Table(title=f"Unused service permissions (>{window_days} days)")
        table.add_column("principal", style="cyan")
        table.add_column("granted", justify="right")
        table.add_column("used", justify="right", style="green")
        table.add_column("unused", justify="right", style="yellow")
        for row in rows:
            table.add_row(
                row.principal_id.split("/")[-1],
                str(len(row.granted)),
                str(len(row.used)),
                ", ".join(row.unused) or "-",
            )
        console.print(table)


def _render_cloud_findings(
    cloud: str,
    environment_id: str,
    scored: list[object],
    names: dict[str, str],
    *,
    out: Path | None,
    explain: bool,
    sarif: Path | None,
    fail_on: str,
) -> None:
    """Shared rendering for cloud scans (Azure, GCP): table, exports, and gate."""

    import json

    from trustmesh.formats import findings_to_sarif
    from trustmesh.reach.report import scored_findings_to_dict

    fail_on = fail_on.lower()
    if fail_on not in {*_SEVERITY_RANK, "none"}:
        raise typer.BadParameter("--fail-on must be critical|high|medium|low|none")

    table = Table(title=f"{cloud} escalation findings ({environment_id})")
    table.add_column("id", style="dim")
    table.add_column("risk", justify="right", style="bold")
    table.add_column("severity")
    table.add_column("source", style="cyan")
    table.add_column("target", style="magenta")
    for item in scored:
        table.add_row(
            item.path.finding_id(),  # type: ignore[attr-defined]
            f"{item.risk_score:.1f}",  # type: ignore[attr-defined]
            item.severity.value,  # type: ignore[attr-defined]
            names.get(item.path.source_id, item.path.source_id),  # type: ignore[attr-defined]
            names.get(item.path.target_id, item.path.target_id),  # type: ignore[attr-defined]
        )
    console.print(table)
    console.print(f"{len(scored)} {cloud} escalation findings.")

    if explain:
        for item in scored:
            console.print()
            console.print(item.narrative)  # type: ignore[attr-defined]

    if out is not None:
        payload = scored_findings_to_dict(environment_id, scored)
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        console.print(f"wrote {out}")

    if sarif is not None:
        sarif.write_text(
            json.dumps(findings_to_sarif(environment_id, scored), indent=2),  # type: ignore[arg-type]
            encoding="utf-8",
        )
        console.print(f"wrote {sarif}")

    if fail_on != "none":
        threshold = _SEVERITY_RANK[fail_on]
        over = [
            s
            for s in scored
            if _SEVERITY_RANK[s.severity.value] >= threshold  # type: ignore[attr-defined]
        ]
        if over:
            console.print(
                f"[bold red]POLICY GATE FAILED: {len(over)} findings at or "
                f"above {fail_on}.[/bold red]"
            )
            raise typer.Exit(code=1)


@app.command()
def azure(
    export: Path = typer.Argument(
        ..., help="path to an Azure RBAC export JSON (principals, roles, assignments)"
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
    """Analyze an Azure RBAC export for privilege-escalation paths."""

    from trustmesh.azure import parse_azure_export, score_azure

    data = _load_json(export)
    model = parse_azure_export(data)
    names = {pid: p.name for pid, p in model.principals.items()}
    result, scored = score_azure(data)
    _render_cloud_findings(
        "Azure",
        result.environment_id,
        list(scored),
        names,
        out=out,
        explain=explain,
        sarif=sarif,
        fail_on=fail_on,
    )


@app.command()
def gcp(
    export: Path = typer.Argument(
        ..., help="path to a GCP IAM export JSON (bindings, optional roles/SAs)"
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
    """Analyze a GCP IAM export for privilege-escalation paths."""

    from trustmesh.gcp import score_gcp

    data = _load_json(export)
    result, scored = score_gcp(data)
    _render_cloud_findings(
        "GCP",
        result.environment_id,
        list(scored),
        {},
        out=out,
        explain=explain,
        sarif=sarif,
        fail_on=fail_on,
    )


@app.command()
def monitor(
    environment: Path = typer.Argument(..., help="the current environment JSON file"),
    against: Path = typer.Option(
        ..., "--against", help="the previous environment JSON to compare against"
    ),
    webhook: str = typer.Option(
        None, "--webhook", help="POST drift alerts as JSON to this URL (opt-in)"
    ),
    fail_on_new: bool = typer.Option(
        False, "--fail-on-new", help="exit non-zero if any new escalation path appeared"
    ),
    suppressions_file: Path = typer.Option(
        None,
        "--suppressions",
        help="suppressions file (default: .trustmesh.yml in this directory, if any)",
    ),
    no_suppressions: bool = typer.Option(
        False, "--no-suppressions", help="ignore every suppression"
    ),
) -> None:
    """Detect attack-surface drift versus a previous capture and alert on new paths."""

    from trustmesh.monitor import ConsoleNotifier, WebhookNotifier, detect_drift

    suppressions = _suppressions(suppressions_file, no_suppressions)
    baseline = load_environment(against)
    current = load_environment(environment)

    alert = detect_drift(baseline, current, suppressions)

    console.print(
        f"{alert.total_paths} escalation paths in {current.environment_id}; "
        f"{len(alert.new_paths)} new, {len(alert.resolved_path_ids)} resolved"
        + (f", {alert.suppressed} suppressed." if alert.suppressed else ".")
    )
    if alert.has_new:
        console_notifier = ConsoleNotifier()
        console_notifier.notify(alert)
        for line in console_notifier.messages:
            console.print(line)
        # Webhook delivery is best-effort: a failure must not mask the finding.
        if webhook:
            try:
                WebhookNotifier(webhook).notify(alert)
                console.print("[dim]alert delivered to webhook[/dim]")
            except Exception as exc:
                console.print(f"[yellow]webhook delivery failed: {exc}[/yellow]")
    else:
        console.print(
            "[green]No new escalation paths; surface is stable or reduced.[/green]"
        )

    if fail_on_new and alert.has_new:
        raise typer.Exit(code=1)


@app.command()
def report(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    use_llm: bool = typer.Option(
        False,
        "--llm",
        help="use Claude to rephrase the summary (opt-in, needs credentials)",
    ),
    out: Path = typer.Option(
        None, "--out", "-o", help="write the Markdown report to this path"
    ),
) -> None:
    """Generate a plain-language stakeholder report for an environment."""

    from trustmesh.narrative import generate_stakeholder_report
    from trustmesh.reporting import build_report

    env = load_environment(environment)
    bundle = build_report(env)
    text = generate_stakeholder_report(bundle, use_llm=use_llm)
    if out is not None:
        out.write_text(text, encoding="utf-8")
        console.print(f"wrote {out}")
    else:
        console.print(text)


@app.command()
def timeline(
    scenario: str = typer.Argument(
        "starter-org", help="scenario name with a built-in history"
    ),
) -> None:
    """Show how a scenario's attack surface changed over time."""

    from trustmesh.snapshots import HISTORIES, build_timeline

    builder = HISTORIES.get(scenario)
    if builder is None:
        raise typer.BadParameter(f"no history for scenario: {scenario}")
    points = build_timeline(builder())

    table = Table(title=f"Attack-surface timeline: {scenario}")
    table.add_column("captured", style="cyan")
    table.add_column("paths", justify="right")
    table.add_column("added", justify="right", style="red")
    table.add_column("removed", justify="right", style="green")
    for point in points:
        table.add_row(
            point.captured_at[:10],
            str(point.escalation_paths),
            str(point.added),
            str(point.removed),
        )
    console.print(table)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="host to bind"),
    port: int = typer.Option(8000, help="port to bind"),
    dev: bool = typer.Option(
        False,
        "--dev",
        help="local development: allow running without API keys (loopback only)",
    ),
    ui: bool = typer.Option(
        False,
        "--ui",
        help="also serve the bundled web console at /ui/ (or set TRUSTMESH_UI=true)",
    ),
) -> None:
    """Run the TrustMesh HTTP API (requires the 'api' extra).

    Configure API keys with TRUSTMESH_API_KEYS (see 'trustmesh keys generate').
    Without keys the server refuses to start, except with --dev (loopback only) or
    TRUSTMESH_REQUIRE_AUTH=false behind an authenticating gateway. With --ui the
    web console is served at http://HOST:PORT/ui/ and calls this server.
    """

    try:
        import uvicorn
    except ImportError as exc:
        raise typer.BadParameter(
            "the API server needs the 'api' extra: pip install 'trustmesh[api]'"
        ) from exc

    from trustmesh.api import create_app
    from trustmesh.api.keys import KeyConfigError
    from trustmesh.api.security import AuthConfigurationError
    from trustmesh.api.ui import UIBundleMissingError
    from trustmesh.config import get_settings
    from trustmesh.store import SchemaOutOfDateError

    if dev and host not in {"127.0.0.1", "localhost", "::1"}:
        raise typer.BadParameter(
            "--dev only binds to the loopback interface; drop --host or use 127.0.0.1",
            param_hint="--host",
        )
    try:
        application = create_app(dev=dev, ui=True if ui else None)
    except (
        SchemaOutOfDateError,
        AuthConfigurationError,
        KeyConfigError,
        UIBundleMissingError,
    ) as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    except ValidationError as exc:
        console.print(f"[red]error:[/red] invalid TRUSTMESH_* configuration: {exc}")
        raise typer.Exit(code=1) from exc
    if ui or get_settings().ui:
        console.print(f"web console: http://{host}:{port}/ui/")
    uvicorn.run(application, host=host, port=port)


@app.command()
def remediate(
    environment: Path = typer.Argument(
        ..., help="path to an IR-shaped environment JSON file"
    ),
    out: Path = typer.Option(
        None, "--out", "-o", help="write the JSON patch of all edits to this path"
    ),
    show_diff: bool = typer.Option(
        False, "--diff", help="print a unified diff for each recommended edit"
    ),
    pr: Path = typer.Option(
        None,
        "--pr",
        help="write pull-request-ready artifacts (PR body, diff, patch) to this dir",
    ),
    open_pr: bool = typer.Option(
        False, "--open-pr", help="open (or update) a pull request with the remediation"
    ),
    repo: str = typer.Option(None, "--repo", help="owner/name, for --open-pr"),
    base: str = typer.Option(
        None, "--base", help="base branch (default: the repository's default branch)"
    ),
    branch: str = typer.Option(
        None, "--branch", help="PR branch (default: trustmesh/remediate-<environment>)"
    ),
    policy_map: Path = typer.Option(
        None,
        "--policy-map",
        help="JSON map of policy id -> file in this checkout, patched in place "
        "(`iac terraform --policy-map` writes one)",
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="with --open-pr: print the GitHub API calls, send none"
    ),
    api_url: str = typer.Option(
        None,
        "--api-url",
        help="GitHub API URL (default: $GITHUB_API_URL or api.github.com)",
    ),
    usage_file: Path = typer.Option(None, "--usage", help=USAGE_OPTION_HELP),
) -> None:
    """Build a least-privilege remediation plan and measure its effect.

    With ``--open-pr`` the plan is committed to a branch and opened as a pull
    request (token from GITHUB_TOKEN or GH_TOKEN). With ``--usage``, grants unused
    in the CloudTrail window are removed first. Nothing touches the cloud.
    """

    import json

    from trustmesh.remediate import (
        build_plan,
        build_pr_artifacts,
        to_json_patch,
        to_unified_diff,
    )

    env = load_environment(environment)
    usage = load_usage(usage_file)
    plan = build_plan(env, usage=usage)

    table = Table(title=f"Remediation plan for {env.environment_id}")
    table.add_column("edit", style="cyan")
    table.add_column("paths after", justify="right")
    table.add_column("eliminated", justify="right", style="green")
    for step in plan.steps:
        table.add_row(
            step.edit.describe(),
            str(step.result.paths_after),
            str(step.result.paths_eliminated),
        )
    console.print(table)
    if usage is not None:
        for step in plan.steps:
            console.print(f"[dim]- {step.rationale}[/dim]")
    console.print(
        f"Escalation paths reduced from {plan.initial_paths} to {plan.final_paths} "
        f"({plan.reduction_pct}%) with {len(plan.steps)} targeted edits."
    )

    if show_diff:
        for step in plan.steps:
            console.print()
            console.print(to_unified_diff(env, step.edit) or "(no diff)")

    if out is not None:
        patch = to_json_patch([step.edit for step in plan.steps])
        out.write_text(json.dumps(patch, indent=2), encoding="utf-8")
        console.print(f"wrote {out}")

    if pr is not None:
        pr.mkdir(parents=True, exist_ok=True)
        for filename, content in build_pr_artifacts(env, plan).items():
            (pr / filename).write_text(content, encoding="utf-8")
            console.print(f"wrote {pr / filename}")

    if open_pr:
        _open_remediation_pr(env, plan, repo, base, branch, policy_map, dry_run, api_url)
    elif repo or dry_run or policy_map:
        raise typer.BadParameter("--repo, --policy-map and --dry-run need --open-pr")


def _open_remediation_pr(
    env: Environment,
    plan: RemediationPlan,
    repo: str | None,
    base: str | None,
    branch: str | None,
    policy_map: Path | None,
    dry_run: bool,
    api: str | None,
) -> None:
    from trustmesh.cli.github import api_url, require_httpx

    require_httpx()
    from trustmesh.github import (
        GitHubClient,
        GitHubError,
        open_pull_request,
        token_from_env,
    )
    from trustmesh.github.remediation import load_policy_map, remediation_change
    from trustmesh.remediate.pull_request import suggested_branch

    if not repo:
        raise typer.BadParameter("--open-pr needs --repo owner/name")
    if not plan.steps:
        console.print("Nothing to remediate; no pull request opened.")
        return
    try:
        mapping = load_policy_map(policy_map) if policy_map is not None else None
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(f"--policy-map: {exc}") from exc
    change = remediation_change(env, plan, policy_map=mapping)
    title = f"TrustMesh: remediate {plan.initial_paths - plan.final_paths} escalation path(s) in {plan.environment_id}"
    try:
        with GitHubClient(token_from_env(), api_url(api), dry_run=dry_run) as client:
            result = open_pull_request(
                client,
                repo,
                files=change.files,
                branch=branch or suggested_branch(plan),
                base=base,
                title=title,
                body=change.body,
            )
    except GitHubError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    for path in change.in_place:
        console.print(f"patched in place: {path}")
    for edit in change.unmatched:
        console.print(f"[yellow]not applied in place:[/yellow] {edit.describe()}")
    if result.action == "planned":
        console.print(
            f"Dry run: would commit {len(change.files)} file(s) to {result.branch}:"
        )
        for call in result.planned:
            console.print(f"  {call}")
        return
    console.print(f"Pull request {result.action}: {result.url}")


def _register_render() -> None:
    from trustmesh.cli.render import render_command
    from trustmesh.cli.views import (
        dashboard_command,
        graph_ascii_command,
        paths_command,
        tui_command,
    )

    graph_app.command("render")(render_command)
    graph_app.command("ascii")(graph_ascii_command)
    app.command("dashboard")(dashboard_command)
    app.command("paths")(paths_command)
    app.command("tui")(tui_command)


_register_render()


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


@ingest_app.command("aws")
def ingest_aws(
    profile: str = typer.Option(None, "--profile", help="AWS profile to use"),
    region: str = typer.Option(None, "--region", help="AWS region"),
    resources: bool = typer.Option(
        False, "--resources", help="also read S3 bucket and KMS key policies"
    ),
    out: Path = typer.Option(
        None, "--out", "-o", help="write the ingested environment JSON to this path"
    ),
    run_analysis: bool = typer.Option(
        False, "--analyze", help="analyze the account and print the findings summary"
    ),
) -> None:
    """Read a live AWS account's IAM configuration (read-only) into an environment."""

    try:
        from trustmesh.ingest.live_aws import ingest_live_aws
    except ImportError as exc:
        raise typer.BadParameter(
            "live AWS ingestion needs the 'aws' extra: pip install 'trustmesh[aws]'"
        ) from exc

    try:
        env = ingest_live_aws(profile=profile, region=region, include_resources=resources)
    except Exception as exc:  # surface credential/permission errors cleanly
        raise typer.BadParameter(f"could not read the AWS account: {exc}") from exc

    console.print(
        f"Ingested {len(env.identities)} identities and {len(env.resources)} "
        f"resources from {env.environment_id}."
    )

    if out is not None:
        dump_environment(env, out)
        console.print(f"wrote {out}")

    if run_analysis:
        from trustmesh.risk import score_environment, score_severity_counts

        _, scored = score_environment(env)
        counts = score_severity_counts(scored)
        summary = ", ".join(
            f"{level}: {counts[level]}" for level in counts if counts[level]
        )
        console.print(f"{len(scored)} escalation findings ({summary or 'none'}).")


@ingest_app.command("aws-org")
def ingest_aws_org_command(
    profile: str = typer.Option(
        None, "--profile", help="AWS profile in the management account"
    ),
    region: str = typer.Option(None, "--region", help="AWS region"),
    role_name: str = typer.Option(
        "TrustMeshReadOnly",
        "--role-name",
        help="read-only role to assume in each member account",
    ),
    external_id: str = typer.Option(
        None,
        "--external-id",
        envvar="TRUSTMESH_EXTERNAL_ID",
        help="external id the member roles require (or TRUSTMESH_EXTERNAL_ID)",
        show_default=False,
    ),
    include: list[str] = typer.Option(
        [],
        "--include",
        help="only these accounts or OUs (id or name, globs allowed; repeatable)",
    ),
    exclude: list[str] = typer.Option(
        [], "--exclude", help="skip these accounts or OUs (id or name, globs; repeatable)"
    ),
    max_workers: int = typer.Option(
        8, "--max-workers", min=1, max=64, help="accounts read at once"
    ),
    resources: bool = typer.Option(
        False, "--resources", help="also read S3 bucket and KMS key policies"
    ),
    out: Path = typer.Option(
        None, "--out", "-o", help="write the merged environment JSON to this path"
    ),
    run_analysis: bool = typer.Option(
        False, "--analyze", help="analyze the organization and print the findings summary"
    ),
) -> None:
    """Read a whole AWS Organization (read-only): the OU tree, SCPs and RCPs at every
    level, and each member account through an assumed role."""

    try:
        from trustmesh.ingest.live_aws_org import ingest_aws_org
    except ImportError as exc:
        raise typer.BadParameter(
            "live AWS ingestion needs the 'aws' extra: pip install 'trustmesh[aws]'"
        ) from exc

    from rich.markup import escape

    def progress(account_id: str, error: str | None) -> None:
        if error is None:
            console.print(f"  [green]ok[/green]     {account_id}")
        else:
            console.print(f"  [red]failed[/red] {account_id}: {escape(error)}")

    try:
        result = ingest_aws_org(
            profile=profile,
            region=region,
            role_name=role_name,
            external_id=external_id,
            include=include,
            exclude=exclude,
            max_workers=max_workers,
            include_resources=resources,
            on_account=progress,
        )
    except Exception as exc:  # surface credential/permission errors cleanly
        raise typer.BadParameter(f"could not read the AWS Organization: {exc}") from exc

    env = result.environment
    console.print(
        f"Ingested {len(env.identities)} identities and {len(env.resources)} resources "
        f"from {len(result.scanned)} of {len(env.accounts)} account(s) in {env.environment_id} "
        f"({len(env.organizational_units)} roots/OUs, "
        f"{sum(1 for p in env.policies.values() if p.kind.value in ('scp', 'rcp'))} SCPs/RCPs)."
    )
    if result.filtered:
        console.print(f"Skipped by filters: {len(result.filtered)} account(s).")
    if result.failures:
        console.print(
            f"[yellow]Partial result: {len(result.failures)} account(s) could not be read; "
            "their org policies are kept but their identities are missing.[/yellow]"
        )

    if out is not None:
        dump_environment(env, out)
        console.print(f"wrote {out}")

    if run_analysis:
        from trustmesh.risk import score_environment, score_severity_counts

        _, scored = score_environment(env)
        counts = score_severity_counts(scored)
        summary = ", ".join(
            f"{level}: {counts[level]}" for level in counts if counts[level]
        )
        console.print(f"{len(scored)} escalation findings ({summary or 'none'}).")

    if env.accounts and not result.scanned:
        raise typer.Exit(code=1)


def _write_export(export: dict[str, object], out: Path | None, cloud: str) -> None:
    import json

    console.print(f"Ingested a live {cloud} export.")
    if out is not None:
        out.write_text(json.dumps(export, indent=2), encoding="utf-8")
        console.print(f"wrote {out}")


@ingest_app.command("azure")
def ingest_azure_cmd(
    subscription: str = typer.Option(..., "--subscription", help="Azure subscription id"),
    out: Path = typer.Option(None, "--out", "-o", help="write the export JSON"),
    run_analysis: bool = typer.Option(False, "--analyze", help="analyze after ingest"),
    sarif: Path = typer.Option(None, "--sarif", help="write a SARIF report"),
    fail_on: str = typer.Option("none", "--fail-on", help="gate severity"),
) -> None:
    """Read a live Azure subscription's RBAC (read-only) into an export."""

    try:
        from trustmesh.ingest.live_azure import ingest_azure_live
    except ImportError as exc:
        raise typer.BadParameter(str(exc)) from exc
    try:
        export = ingest_azure_live(subscription)
    except Exception as exc:
        raise typer.BadParameter(f"could not read the subscription: {exc}") from exc

    _write_export(export, out, "Azure")
    if run_analysis or sarif is not None or fail_on != "none":
        from trustmesh.azure import parse_azure_export, score_azure

        names = {pid: p.name for pid, p in parse_azure_export(export).principals.items()}
        result, scored = score_azure(export)
        _render_cloud_findings(
            "Azure",
            result.environment_id,
            list(scored),
            names,
            out=None,
            explain=False,
            sarif=sarif,
            fail_on=fail_on,
        )


@ingest_app.command("gcp")
def ingest_gcp_cmd(
    project: str = typer.Option(..., "--project", help="GCP project id"),
    out: Path = typer.Option(None, "--out", "-o", help="write the export JSON"),
    run_analysis: bool = typer.Option(False, "--analyze", help="analyze after ingest"),
    sarif: Path = typer.Option(None, "--sarif", help="write a SARIF report"),
    fail_on: str = typer.Option("none", "--fail-on", help="gate severity"),
) -> None:
    """Read a live GCP project's IAM (read-only) into an export."""

    try:
        from trustmesh.ingest.live_gcp import ingest_gcp_live
    except ImportError as exc:
        raise typer.BadParameter(str(exc)) from exc
    try:
        export = ingest_gcp_live(project)
    except Exception as exc:
        raise typer.BadParameter(f"could not read the project: {exc}") from exc

    _write_export(export, out, "GCP")
    if run_analysis or sarif is not None or fail_on != "none":
        from trustmesh.gcp import score_gcp

        result, scored = score_gcp(export)
        _render_cloud_findings(
            "GCP",
            result.environment_id,
            list(scored),
            {},
            out=None,
            explain=False,
            sarif=sarif,
            fail_on=fail_on,
        )


@ingest_app.command("k8s")
def ingest_k8s_cmd(
    kubeconfig: Path = typer.Option(
        ..., "--kubeconfig", help="kubeconfig file to read (required; no default is used)"
    ),
    context: str = typer.Option(
        ...,
        "--context",
        help="context to scan (required; the current context is never used)",
    ),
    oidc_issuer: str = typer.Option(
        None, "--oidc-issuer", help="the cluster's OIDC issuer URL, for IRSA federation"
    ),
    cluster_arn: str = typer.Option(None, "--cluster-arn", help="the EKS cluster ARN"),
    token_secrets: bool = typer.Option(
        False,
        "--token-secrets",
        help="also list service-account token secrets (metadata only; data is dropped)",
    ),
    out: Path = typer.Option(None, "--out", "-o", help="write the export JSON"),
    run_analysis: bool = typer.Option(False, "--analyze", help="analyze after ingest"),
    sarif: Path = typer.Option(None, "--sarif", help="write a SARIF report"),
    fail_on: str = typer.Option("none", "--fail-on", help="gate severity"),
) -> None:
    """Read a live cluster's RBAC (read-only list calls) into an export."""

    from trustmesh.ingest.live_k8s import ingest_k8s_live

    if not kubeconfig.is_file():
        raise typer.BadParameter(f"kubeconfig not found: {kubeconfig}")
    cluster: dict[str, str] = {}
    if oidc_issuer:
        cluster["oidc_issuer"] = oidc_issuer
    if cluster_arn:
        cluster["arn"] = cluster_arn
        cluster["provider"] = "eks"
    try:
        export = ingest_k8s_live(
            str(kubeconfig), context, cluster=cluster, include_token_secrets=token_secrets
        )
    except ImportError as exc:
        raise typer.BadParameter(str(exc)) from exc
    except Exception as exc:
        raise typer.BadParameter(f"could not read the cluster: {exc}") from exc

    _write_export(export, out, "Kubernetes")
    if run_analysis or sarif is not None or fail_on != "none":
        from trustmesh.k8s import score_k8s

        result, scored = score_k8s(export)
        _render_cloud_findings(
            "Kubernetes",
            result.environment_id,
            list(scored),
            {},
            out=None,
            explain=False,
            sarif=sarif,
            fail_on=fail_on,
        )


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
