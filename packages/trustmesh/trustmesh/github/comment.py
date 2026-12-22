"""A sticky pull-request comment: one comment, edited in place on every run."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from trustmesh.github.client import GitHubClient

MARKER = "<!-- trustmesh-gate -->"


def upsert_comment(
    client: GitHubClient, repo: str, number: int, body: str, *, marker: str = MARKER
) -> str:
    """Create the comment, or update the one that carries ``marker``.

    Returns ``"created"``, ``"updated"`` or ``"planned"`` (dry run).
    """

    from trustmesh.github.client import check_repo

    check_repo(repo)
    if marker not in body:
        body = f"{marker}\n{body}"
    existing = None
    page = 1
    while existing is None:
        comments = client.get(
            f"/repos/{repo}/issues/{number}/comments", per_page=100, page=page
        )
        if not comments:
            break
        existing = next((c for c in comments if marker in (c.get("body") or "")), None)
        if len(comments) < 100:
            break
        page += 1
    if existing is not None:
        client.write(
            "PATCH",
            f"/repos/{repo}/issues/comments/{existing['id']}",
            {"body": body},
            "update the TrustMesh comment",
        )
        return "planned" if client.dry_run else "updated"
    client.write(
        "POST",
        f"/repos/{repo}/issues/{number}/comments",
        {"body": body},
        f"comment on #{number}",
    )
    return "planned" if client.dry_run else "created"
