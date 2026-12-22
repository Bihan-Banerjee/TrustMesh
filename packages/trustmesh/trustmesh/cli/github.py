"""``trustmesh github``: post the gate result on a pull request."""

from __future__ import annotations

import os
from pathlib import Path

import typer
from rich.console import Console

github_app = typer.Typer(help="Work with GitHub pull requests.", no_args_is_help=True)
console = Console()

API_URL = typer.Option(
    None, "--api-url", help="GitHub API URL (default: $GITHUB_API_URL or api.github.com)"
)


def require_httpx() -> None:
    try:
        import httpx  # noqa: F401
    except ModuleNotFoundError as exc:
        console.print(
            "[red]error:[/red] GitHub support needs httpx: pip install 'trustmesh\\[github]'"
        )
        raise typer.Exit(code=2) from exc


def api_url(value: str | None) -> str:
    from trustmesh.github.client import DEFAULT_API

    return value or os.environ.get("GITHUB_API_URL") or DEFAULT_API


@github_app.command("comment")
def comment(
    body: Path = typer.Argument(..., help="Markdown file, e.g. from `check --summary`"),
    repo: str = typer.Option(..., "--repo", help="owner/name"),
    pr: int = typer.Option(..., "--pr", help="pull request number"),
    dry_run: bool = typer.Option(False, "--dry-run", help="print the API calls instead"),
    api: str = API_URL,
) -> None:
    """Create or update the sticky TrustMesh comment on a pull request.

    The token comes from GITHUB_TOKEN or GH_TOKEN.
    """

    require_httpx()
    from trustmesh.github import GitHubClient, GitHubError, token_from_env, upsert_comment

    try:
        with GitHubClient(token_from_env(), api_url(api), dry_run=dry_run) as client:
            result = upsert_comment(client, repo, pr, body.read_text("utf-8"))
            for call in client.planned:
                console.print(f"[dim]would call[/dim] {call}")
    except (GitHubError, OSError) as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"comment {result} on {repo}#{pr}")
