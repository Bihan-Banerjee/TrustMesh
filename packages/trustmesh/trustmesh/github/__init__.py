"""GitHub integration: open remediation pull requests and keep a sticky PR comment.

The token is read from ``GITHUB_TOKEN`` or ``GH_TOKEN`` only. It is sent in the
``Authorization`` header and never stored, printed, or written to a file.

Names load lazily: the gate summary works without the ``github`` extra (httpx),
which only the API calls need.
"""

from __future__ import annotations

from importlib import import_module
from typing import Any

_EXPORTS = {
    "GitHubClient": "client",
    "GitHubError": "client",
    "token_from_env": "client",
    "MARKER": "comment",
    "upsert_comment": "comment",
    "PullRequestResult": "pr",
    "open_pull_request": "pr",
    "patch_policy_document": "pr",
    "gate_summary": "summary",
}

__all__ = sorted(_EXPORTS)


def __getattr__(name: str) -> Any:
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module 'trustmesh.github' has no attribute {name!r}")
    return getattr(import_module(f"trustmesh.github.{module}"), name)
