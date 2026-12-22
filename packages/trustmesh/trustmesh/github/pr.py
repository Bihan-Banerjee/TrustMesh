"""Open (or update) a pull request that carries a remediation.

Everything lands as one commit on a TrustMesh branch, made with the Git Data
API: blobs, a tree on top of the base branch, a commit, then the branch ref
(created, or force-moved when it already exists, since TrustMesh owns it). An
open pull request for the branch is updated in place, so re-running is safe.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from trustmesh.github.client import GitHubClient, GitHubError, PlannedCall, check_repo
from trustmesh.remediate.model import EditKind, PolicyEdit

_STMT = re.compile(r"#stmt(\d+)$")


@dataclass
class PullRequestResult:
    action: str  # created | updated | planned
    branch: str
    url: str | None = None
    number: int | None = None
    planned: list[PlannedCall] = field(default_factory=list)


def _indent(text: str) -> int:
    for line in text.splitlines()[1:]:
        stripped = line.lstrip(" ")
        if stripped and len(stripped) != len(line):
            return len(line) - len(stripped)
    return 2


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, list) else [value]


def patch_policy_document(
    text: str, edits: list[PolicyEdit]
) -> tuple[str, list[PolicyEdit]]:
    """Apply edits to a policy document's JSON text.

    Statements are matched by ``Sid``, or by position for statements without one
    (TrustMesh names those ``<policy>#stmtN``). Returns the new text and the edits
    that matched nothing, which the caller reports.
    """

    document = json.loads(text)
    statements = _as_list(document.get("Statement"))
    removed: set[int] = set()
    missed: list[PolicyEdit] = []
    for edit in edits:
        index = next(
            (
                i
                for i, s in enumerate(statements)
                if isinstance(s, dict) and s.get("Sid") == edit.sid
            ),
            None,
        )
        if index is None:
            match = _STMT.search(edit.sid)
            if match and int(match.group(1)) < len(statements):
                index = int(match.group(1))
        if index is None or index in removed:
            missed.append(edit)
            continue
        statement = statements[index]
        if edit.kind is EditKind.REMOVE_STATEMENT:
            removed.add(index)
        elif edit.kind is EditKind.REMOVE_ACTION and edit.action is not None:
            actions = _as_list(statement.get("Action"))
            kept = [a for a in actions if str(a).lower() != edit.action.lower()]
            if len(kept) == len(actions):
                missed.append(edit)
            elif not kept:
                removed.add(index)
            else:
                statement["Action"] = kept if len(kept) > 1 else kept[0]
        elif edit.kind is EditKind.SCOPE_RESOURCE:
            resources = list(edit.resources)
            statement["Resource"] = resources if len(resources) != 1 else resources[0]
        else:
            missed.append(edit)
    kept_statements = [s for i, s in enumerate(statements) if i not in removed]
    if isinstance(document.get("Statement"), list) or len(kept_statements) != 1:
        document["Statement"] = kept_statements
    else:
        document["Statement"] = kept_statements[0]
    out = json.dumps(document, indent=_indent(text))
    return out + ("\n" if text.endswith("\n") else ""), missed


def open_pull_request(
    client: GitHubClient,
    repo: str,
    *,
    files: dict[str, str],
    branch: str,
    title: str,
    body: str,
    base: str | None = None,
    message: str | None = None,
) -> PullRequestResult:
    """Commit ``files`` (repo path -> text) to ``branch`` and open or update its PR."""

    check_repo(repo)
    if not files:
        raise GitHubError("nothing to commit")
    for path in files:
        if path.startswith("/") or ".." in path.split("/") or "\\" in path:
            raise GitHubError(f"refusing to write outside the repository: {path}")

    info = client.get(f"/repos/{repo}")
    base = base or (info or {}).get("default_branch") or "main"
    base_ref = client.get(f"/repos/{repo}/git/ref/heads/{base}")
    base_sha = (base_ref or {}).get("object", {}).get("sha", "<base-sha>")
    base_commit = (
        client.get(f"/repos/{repo}/git/commits/{base_sha}") if base_ref else None
    )
    base_tree = (base_commit or {}).get("tree", {}).get("sha", "<base-tree>")

    tree = []
    for path, content in sorted(files.items()):
        blob = client.write(
            "POST",
            f"/repos/{repo}/git/blobs",
            {"content": content, "encoding": "utf-8"},
            f"blob {path}",
        )
        tree.append(
            {
                "path": path,
                "mode": "100644",
                "type": "blob",
                "sha": (blob or {}).get("sha", f"<blob {path}>"),
            }
        )
    new_tree = client.write(
        "POST",
        f"/repos/{repo}/git/trees",
        {"base_tree": base_tree, "tree": tree},
        f"tree with {len(tree)} file(s)",
    )
    commit = client.write(
        "POST",
        f"/repos/{repo}/git/commits",
        {
            "message": message or title,
            "tree": (new_tree or {}).get("sha", "<tree>"),
            "parents": [base_sha],
        },
        f"commit on {base}",
    )
    commit_sha = (commit or {}).get("sha", "<commit>")

    existing_ref = client.get(f"/repos/{repo}/git/ref/heads/{branch}", allow_404=True)
    if existing_ref is None:
        client.write(
            "POST",
            f"/repos/{repo}/git/refs",
            {"ref": f"refs/heads/{branch}", "sha": commit_sha},
            f"create branch {branch}",
        )
    else:
        client.write(
            "PATCH",
            f"/repos/{repo}/git/refs/heads/{branch}",
            {"sha": commit_sha, "force": True},
            f"move branch {branch}",
        )

    owner = repo.split("/", 1)[0]
    open_prs = (
        client.get(f"/repos/{repo}/pulls", head=f"{owner}:{branch}", state="open") or []
    )
    if open_prs:
        number = int(open_prs[0]["number"])
        updated = client.write(
            "PATCH",
            f"/repos/{repo}/pulls/{number}",
            {"title": title, "body": body},
            f"update PR #{number}",
        )
        url = (updated or open_prs[0]).get("html_url")
        action = "planned" if client.dry_run else "updated"
        return PullRequestResult(action, branch, url, number, list(client.planned))
    created = client.write(
        "POST",
        f"/repos/{repo}/pulls",
        {"title": title, "body": body, "head": branch, "base": base},
        f"open PR {branch} -> {base}",
    )
    if client.dry_run:
        return PullRequestResult("planned", branch, planned=list(client.planned))
    return PullRequestResult(
        "created", branch, created.get("html_url"), created.get("number")
    )
