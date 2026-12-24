"""A small GitHub REST client over httpx, with a dry-run mode."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

import httpx

DEFAULT_API = "https://api.github.com"
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class GitHubError(RuntimeError):
    """A GitHub API call failed, or the request was invalid."""


def token_from_env() -> str | None:
    """The token from ``GITHUB_TOKEN`` or ``GH_TOKEN``; never from anywhere else."""

    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return None


def check_repo(repo: str) -> str:
    if not _REPO.match(repo):
        raise GitHubError(f"--repo must look like owner/name, not {repo!r}")
    return repo


@dataclass
class PlannedCall:
    method: str
    path: str
    summary: str

    def __str__(self) -> str:
        return f"{self.method} {self.path}  {self.summary}".rstrip()


@dataclass
class GitHubClient:
    """Calls the GitHub REST API.

    With ``dry_run`` set, read calls still go out (when a token is available) so
    the plan reflects the repository, and every write is recorded in ``planned``
    instead of being sent. With no token, a dry run makes no requests at all.
    """

    token: str | None
    api_url: str = DEFAULT_API
    dry_run: bool = False
    transport: httpx.BaseTransport | None = None
    planned: list[PlannedCall] = field(default_factory=list)
    _http: httpx.Client | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        self.token = self.token or None  # an empty token is no token
        if self.token is None and not self.dry_run:
            raise GitHubError("set GITHUB_TOKEN or GH_TOKEN to call the GitHub API")

    @property
    def offline(self) -> bool:
        return self.dry_run and self.token is None

    def _client(self) -> httpx.Client:
        if self._http is None:
            headers = {
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "trustmesh",
                # Never reached without a token: a real run needs one, and a dry run
                # without one is offline and sends nothing.
                "Authorization": f"Bearer {self.token}",
            }
            self._http = httpx.Client(
                base_url=self.api_url.rstrip("/"),
                headers=headers,
                timeout=30.0,
                transport=self.transport,
            )
        return self._http

    def close(self) -> None:
        if self._http is not None:
            self._http.close()
            self._http = None

    def __enter__(self) -> GitHubClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def get(self, path: str, *, allow_404: bool = False, **params: Any) -> Any:
        if self.offline:
            return None
        response = self._client().get(path, params=params or None)
        if allow_404 and response.status_code == 404:
            return None
        return self._result("GET", path, response)

    def write(
        self, method: str, path: str, body: dict[str, Any], summary: str = ""
    ) -> Any:
        if self.dry_run:
            self.planned.append(PlannedCall(method, path, summary))
            return None
        response = self._client().request(method, path, json=body)
        return self._result(method, path, response)

    @staticmethod
    def _result(method: str, path: str, response: httpx.Response) -> Any:
        if response.status_code >= 400:
            try:
                message = response.json().get("message", "")
            except ValueError:
                message = response.text[:200]
            raise GitHubError(
                f"{method} {path} failed: {response.status_code} {message}".rstrip()
            )
        if response.status_code == 204 or not response.content:
            return None
        return response.json()
