"""``trustmesh iac``: scan Terraform plans and CloudFormation templates."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape

from trustmesh.iac.model import IacModel
from trustmesh.ir.models import Environment

iac_app = typer.Typer(
    help="Scan infrastructure as code for escalation paths before it is deployed.",
    no_args_is_help=True,
)
console = Console()

_BASELINE = typer.Option(
    None,
    "--baseline",
    help="a live environment JSON (e.g. from `ingest aws`); the code is merged over it "
    "and only paths it introduces fail the gate",
)
_FAIL_ON = typer.Option(
    "critical",
    "--fail-on",
    help="severity that fails the gate (critical|high|medium|low|none)",
)
_SARIF = typer.Option(None, "--sarif", help="write SARIF 2.1.0 with source locations")
_SUMMARY = typer.Option(
    None,
    "--summary",
    help="write the result as Markdown (for a PR comment or job summary)",
)
_OUT = typer.Option(None, "--out", "-o", help="write the resulting environment JSON")
_ACCOUNT = typer.Option(
    None,
    "--account-id",
    help="account the code deploys to (default: from the input or baseline)",
)
_SUPPRESSIONS = typer.Option(
    None, "--suppressions", help="suppressions file (default: .trustmesh.yml)"
)
_NO_SUPPRESSIONS = typer.Option(
    False, "--no-suppressions", help="ignore every suppression"
)


@iac_app.command("terraform")
def terraform(
    plan: Path = typer.Argument(..., help="`terraform show -json plan.out > plan.json`"),
    source_dir: Path = typer.Option(
        None,
        "--source-dir",
        help="the Terraform root module (default: the plan's directory)",
    ),
    account_id: str = _ACCOUNT,
    baseline: Path = _BASELINE,
    fail_on: str = _FAIL_ON,
    sarif: Path = _SARIF,
    summary: Path = _SUMMARY,
    out: Path = _OUT,
    policy_map: Path = typer.Option(
        None,
        "--policy-map",
        help="write the policies kept in their own JSON files (policy id -> path), "
        "for `remediate --open-pr --policy-map` to patch in place",
    ),
    suppressions_file: Path = _SUPPRESSIONS,
    no_suppressions: bool = _NO_SUPPRESSIONS,
) -> None:
    """Scan a Terraform plan (JSON) and gate on the escalation paths it creates."""

    from trustmesh.iac import IacError, read_terraform_plan

    base = _load_baseline(baseline)
    try:
        model = read_terraform_plan(
            plan, source_dir=source_dir, account=account_id or _base_account(base)
        )
    except IacError as exc:
        raise typer.BadParameter(str(exc)) from exc
    if policy_map is not None:
        policy_map.write_text(json.dumps(model.policy_files, indent=2) + "\n", "utf-8")
        console.print(f"wrote {policy_map} ({len(model.policy_files)} policy file(s))")
    _gate(
        "iac-terraform",
        model,
        base,
        baseline,
        fail_on,
        sarif,
        summary,
        out,
        suppressions_file,
        no_suppressions,
    )


@iac_app.command("cfn")
def cloudformation(
    template: Path = typer.Argument(..., help="a CloudFormation template (YAML or JSON)"),
    region: str = typer.Option("us-east-1", "--region", help="value of AWS::Region"),
    account_id: str = _ACCOUNT,
    baseline: Path = _BASELINE,
    fail_on: str = _FAIL_ON,
    sarif: Path = _SARIF,
    summary: Path = _SUMMARY,
    out: Path = _OUT,
    suppressions_file: Path = _SUPPRESSIONS,
    no_suppressions: bool = _NO_SUPPRESSIONS,
) -> None:
    """Scan a CloudFormation template and gate on the escalation paths it creates."""

    from trustmesh.iac import IacError, read_cloudformation

    base = _load_baseline(baseline)
    try:
        model = read_cloudformation(
            template, account=account_id or _base_account(base), region=region
        )
    except IacError as exc:
        raise typer.BadParameter(str(exc)) from exc
    _gate(
        "iac-cloudformation",
        model,
        base,
        baseline,
        fail_on,
        sarif,
        summary,
        out,
        suppressions_file,
        no_suppressions,
    )


def _load_baseline(path: Path | None) -> Environment | None:
    if path is None:
        return None
    from trustmesh.cli.main import load_environment

    return load_environment(path)


def _base_account(base: Environment | None) -> str | None:
    if base is None or not base.accounts:
        return None
    return str(base.accounts[0].account_id)


def _gate(
    environment_id: str,
    model: IacModel,
    base: Environment | None,
    baseline: Path | None,
    fail_on: str,
    sarif: Path | None,
    summary: Path | None,
    out: Path | None,
    suppressions_file: Path | None,
    no_suppressions: bool,
) -> None:
    from trustmesh.cli.main import _suppressions, run_gate
    from trustmesh.ingest.fixture import dump_environment

    suppressions = _suppressions(suppressions_file, no_suppressions)
    env = model.environment(
        base.environment_id if base is not None else environment_id, base
    )
    console.print(
        f"Read {len(model.identities)} identities, {len(model.policies)} policies and "
        f"{len(model.resources)} resources (account {model.account})."
    )
    if model.unknowns:
        console.print(
            f"[yellow]{len(model.unknowns)} value(s) could not be resolved and are not analyzed:[/yellow]"
        )
        for note in model.unknowns:
            console.print(f"  [dim]{escape(note)}[/dim]")
    if out is not None:
        dump_environment(env, out)
        console.print(f"wrote {out}")
    run_gate(
        env,
        base_env=base,
        base_label=baseline.name if baseline is not None else "",
        fail_on=fail_on,
        sarif=sarif,
        suppressions=suppressions,
        locations=lambda item: model.location_of(item.path, env),
        summary=summary,
    )
