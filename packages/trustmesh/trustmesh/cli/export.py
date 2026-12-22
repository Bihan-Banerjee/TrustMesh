"""``trustmesh export`` (OCSF, ASFF, CSV, Markdown, HTML, JUnit, Splunk, SARIF)
and ``trustmesh compliance`` (findings mapped to CIS AWS 3.0 and NIST 800-53 r5).

Both take one export of any supported cloud, or several to analyze federated,
and honor ``.trustmesh.yml`` suppressions like ``check`` does.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

console = Console()

INPUT_HELP = (
    "an environment or cloud export (AWS, Azure, GCP, Kubernetes); "
    "several files are analyzed as one federated graph"
)
SUPPRESSIONS_HELP = (
    "suppressions file (default: .trustmesh.yml in this directory, if any)"
)
HEC_TOKEN_ENV = "TRUSTMESH_SPLUNK_HEC_TOKEN"


def _report(
    paths: list[Path], suppressions_file: Path | None, no_suppressions: bool
) -> dict[str, Any]:
    from trustmesh.cli.main import _suppressions
    from trustmesh.formats.export import report_from_files

    suppressions = _suppressions(suppressions_file, no_suppressions)
    try:
        return report_from_files(paths, suppressions=suppressions)
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="INPUTS") from None


def export_command(
    inputs: list[Path] = typer.Argument(..., help=INPUT_HELP, show_default=False),
    fmt: str = typer.Option(
        ..., "--format", "-f", help="ocsf|asff|csv|md|html|junit|splunk|sarif"
    ),
    out: Path = typer.Option(None, "--out", "-o", help="write here instead of stdout"),
    account_id: str = typer.Option(
        None, "--account-id", help="ASFF: the Security Hub account (12 digits)"
    ),
    region: str = typer.Option(
        "us-east-1", "--region", help="ASFF: the Security Hub region"
    ),
    push: bool = typer.Option(
        False,
        "--push",
        help="asff: BatchImportFindings into Security Hub with your AWS credentials; "
        f"splunk: send to --hec-url with the token in {HEC_TOKEN_ENV}",
    ),
    profile: str = typer.Option(None, "--profile", help="ASFF --push: AWS profile"),
    hec_url: str = typer.Option(
        None, "--hec-url", help="Splunk --push: the HEC base URL"
    ),
    hec_index: str = typer.Option(None, "--hec-index", help="Splunk: the target index"),
    fail_on: str = typer.Option(
        "high", "--fail-on", help="JUnit: lowest severity reported as a failing test"
    ),
    suppressions_file: Path = typer.Option(
        None, "--suppressions", help=SUPPRESSIONS_HELP
    ),
    no_suppressions: bool = typer.Option(
        False, "--no-suppressions", help="ignore every suppression"
    ),
) -> None:
    """Export findings for a SIEM, Security Hub, a spreadsheet, CI, or a person."""

    from trustmesh.formats.asff import AsffError
    from trustmesh.formats.export import FORMATS, render

    if fmt not in FORMATS:
        raise typer.BadParameter(
            f"unknown format {fmt!r} ({'|'.join(FORMATS)})", param_hint="--format"
        )
    if push and fmt not in ("asff", "splunk"):
        raise typer.BadParameter(
            "--push works with --format asff or splunk", param_hint="--push"
        )
    report = _report(inputs, suppressions_file, no_suppressions)
    if push:
        _push(
            fmt,
            report,
            account_id=account_id,
            region=region,
            profile=profile,
            hec_url=hec_url,
            hec_index=hec_index,
        )
        return
    try:
        text = render(
            report,
            fmt,
            account_id=account_id,
            region=region,
            fail_on=fail_on,
            index=hec_index,
        )
    except (AsffError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from None
    if out is None:
        typer.echo(text, nl=False)
        return
    out.write_text(text, encoding="utf-8")
    count = len(report.get("findings", []))
    console.print(f"wrote {count} finding(s) as {fmt} to {out}")


def _push(
    fmt: str,
    report: dict[str, Any],
    *,
    account_id: str | None,
    region: str,
    profile: str | None,
    hec_url: str | None,
    hec_index: str | None,
) -> None:
    if fmt == "asff":
        from trustmesh.formats.asff import AsffError, push_asff, to_asff

        if not account_id:
            raise typer.BadParameter(
                "--push needs --account-id", param_hint="--account-id"
            )
        try:
            findings = to_asff(report, account_id=account_id, region=region)
        except AsffError as exc:
            raise typer.BadParameter(str(exc)) from None
        try:
            import boto3
        except ImportError:  # pragma: no cover - boto3 ships with the aws extra
            raise typer.BadParameter(
                "--push needs boto3: pip install 'trustmesh[aws]'"
            ) from None
        session = boto3.Session(profile_name=profile, region_name=region)
        result = push_asff(findings, session.client("securityhub"))
        console.print(
            f"imported {result['imported']} finding(s) into Security Hub ({region})"
        )
        for failure in result["failed"]:
            console.print(
                f"[red]failed {failure.get('Id')}: {failure.get('ErrorCode')} "
                f"{failure.get('ErrorMessage')}[/red]"
            )
        if result["failed"]:
            raise typer.Exit(code=1)
        return
    from trustmesh.formats.splunk import HecError, hec_events, push_hec

    token = os.environ.get(HEC_TOKEN_ENV)
    if not hec_url:
        raise typer.BadParameter("--push needs --hec-url", param_hint="--hec-url")
    if not token:
        raise typer.BadParameter(f"set the HEC token in {HEC_TOKEN_ENV}")
    try:
        sent = push_hec(hec_events(report, index=hec_index), url=hec_url, token=token)
    except HecError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from None
    console.print(f"sent {sent} event(s) to Splunk HEC")


def compliance_command(
    inputs: list[Path] = typer.Argument(..., help=INPUT_HELP, show_default=False),
    framework: str = typer.Option(
        "nist-800-53-r5", "--framework", help="cis-aws-3.0|nist-800-53-r5|all"
    ),
    out: Path = typer.Option(None, "--out", "-o", help="write the mapping as JSON"),
    as_json: bool = typer.Option(False, "--json", help="print JSON instead of a table"),
    suppressions_file: Path = typer.Option(
        None, "--suppressions", help=SUPPRESSIONS_HELP
    ),
    no_suppressions: bool = typer.Option(
        False, "--no-suppressions", help="ignore every suppression"
    ),
) -> None:
    """Relate findings to compliance controls (no benchmark text; links to the source)."""

    from trustmesh.compliance import FRAMEWORKS, ComplianceError, assess

    chosen = list(FRAMEWORKS) if framework == "all" else [framework]
    report = _report(inputs, suppressions_file, no_suppressions)
    try:
        results = [assess(report, f) for f in chosen]
    except ComplianceError as exc:
        raise typer.BadParameter(str(exc), param_hint="--framework") from None
    payload = results[0] if len(results) == 1 else {"frameworks": results}
    if out is not None:
        out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if as_json:
        typer.echo(json.dumps(payload, indent=2))
        return
    for result in results:
        table = Table(title=f"{result['title']} {result['version']}")
        table.add_column("control")
        table.add_column("summary")
        table.add_column("status")
        table.add_column("open", justify="right")
        table.add_column("worst")
        for control in result["results"]:
            status = (
                Text("related findings", style="red")
                if control["status"] == "findings"
                else Text("none found", style="green")
            )
            table.add_row(
                control["id"],
                control["title"],
                status,
                str(control["open"]),
                control["max_severity"] or "-",
            )
        console.print(table)
        console.print(
            f"{result['controls_with_findings']} of {len(result['results'])} controls have "
            f"related findings ({result['findings_in_scope']} finding(s) in scope). "
            f"{result['notice']} Source: {result['source']}",
            highlight=False,
        )
    if out is not None:
        console.print(f"wrote the mapping to {out}")
