"""An in-memory GitHub REST API on httpx.MockTransport."""

from __future__ import annotations

import json
import re
from typing import Any

import httpx


class FakeGitHub:
    def __init__(
        self,
        *,
        default_branch: str = "main",
        branch_exists: bool = False,
        open_pr: int | None = None,
        comments: list[dict[str, Any]] | None = None,
        fail: tuple[str, str, int] | None = None,
    ) -> None:
        self.default_branch = default_branch
        self.branch_exists = branch_exists
        self.open_pr = open_pr
        self.comments = comments or []
        self.fail = fail
        self.calls: list[tuple[str, str, Any]] = []
        self.auth: set[str] = set()

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        method, path = request.method, request.url.path
        body = json.loads(request.content) if request.content else None
        self.calls.append((method, path, body))
        self.auth.add(request.headers.get("authorization", ""))
        if self.fail and self.fail[0] == method and re.search(self.fail[1], path):
            return httpx.Response(self.fail[2], json={"message": "nope"})
        repo = "/repos/acme/infra"
        if method == "GET" and path == repo:
            return httpx.Response(200, json={"default_branch": self.default_branch})
        if method == "GET" and path == f"{repo}/git/ref/heads/{self.default_branch}":
            return httpx.Response(200, json={"object": {"sha": "base-sha"}})
        if method == "GET" and path.startswith(f"{repo}/git/ref/heads/"):
            if self.branch_exists:
                return httpx.Response(200, json={"object": {"sha": "old"}})
            return httpx.Response(404, json={"message": "Not Found"})
        if method == "GET" and path == f"{repo}/git/commits/base-sha":
            return httpx.Response(200, json={"tree": {"sha": "base-tree"}})
        if method == "POST" and path == f"{repo}/git/blobs":
            return httpx.Response(201, json={"sha": f"blob-{len(self.calls)}"})
        if method == "POST" and path == f"{repo}/git/trees":
            return httpx.Response(201, json={"sha": "new-tree"})
        if method == "POST" and path == f"{repo}/git/commits":
            return httpx.Response(201, json={"sha": "new-commit"})
        if path.startswith(f"{repo}/git/refs"):
            return httpx.Response(201 if method == "POST" else 200, json={})
        if method == "GET" and path == f"{repo}/pulls":
            prs = [
                {
                    "number": self.open_pr,
                    "html_url": f"https://github.com/acme/infra/pull/{self.open_pr}",
                }
            ]
            return httpx.Response(200, json=prs if self.open_pr else [])
        if method == "POST" and path == f"{repo}/pulls":
            return httpx.Response(
                201,
                json={"number": 7, "html_url": "https://github.com/acme/infra/pull/7"},
            )
        if method == "PATCH" and path.startswith(f"{repo}/pulls/"):
            return httpx.Response(
                200,
                json={"html_url": f"https://github.com/acme/infra/pull/{self.open_pr}"},
            )
        if method == "GET" and re.fullmatch(rf"{repo}/issues/\d+/comments", path):
            page = int(request.url.params.get("page", "1"))
            return httpx.Response(200, json=self.comments[(page - 1) * 100 : page * 100])
        if method == "POST" and path.endswith("/comments"):
            return httpx.Response(201, json={"id": 1})
        if method == "PATCH" and "/issues/comments/" in path:
            return httpx.Response(200, json={"id": 1})
        if method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(500, text="unexpected call")

    def writes(self) -> list[tuple[str, str]]:
        return [(m, p) for m, p, _ in self.calls if m != "GET"]
