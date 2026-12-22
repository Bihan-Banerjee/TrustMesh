"""GitHub client, PR opener, sticky comment and policy patching."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from tests.github.fake import FakeGitHub
from trustmesh.github import (
    MARKER,
    GitHubClient,
    GitHubError,
    open_pull_request,
    patch_policy_document,
    token_from_env,
    upsert_comment,
)
from trustmesh.remediate.model import EditKind, PolicyEdit

TOKEN = "test-token-not-real"


def _client(
    fake: FakeGitHub, *, dry_run: bool = False, token: str | None = TOKEN
) -> GitHubClient:
    return GitHubClient(
        token, "https://api.example.test", dry_run=dry_run, transport=fake.transport()
    )


def test_token_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    assert token_from_env() is None
    monkeypatch.setenv("GH_TOKEN", " b ")
    assert token_from_env() == "b"
    monkeypatch.setenv("GITHUB_TOKEN", "a")
    assert token_from_env() == "a"
    with pytest.raises(GitHubError, match="GITHUB_TOKEN"):
        GitHubClient(None)


def test_opens_a_pull_request_in_one_commit() -> None:
    fake = FakeGitHub(default_branch="trunk")
    with _client(fake) as client:
        result = open_pull_request(
            client,
            "acme/infra",
            files={"b.json": "{}\n", "a/x.diff": "-x\n"},
            branch="trustmesh/fix",
            title="Fix",
            body="Body",
        )
    assert (result.action, result.number, result.url) == (
        "created",
        7,
        "https://github.com/acme/infra/pull/7",
    )
    assert fake.writes() == [
        ("POST", "/repos/acme/infra/git/blobs"),
        ("POST", "/repos/acme/infra/git/blobs"),
        ("POST", "/repos/acme/infra/git/trees"),
        ("POST", "/repos/acme/infra/git/commits"),
        ("POST", "/repos/acme/infra/git/refs"),
        ("POST", "/repos/acme/infra/pulls"),
    ]
    bodies = {(m, p): b for m, p, b in fake.calls}
    tree = bodies[("POST", "/repos/acme/infra/git/trees")]
    assert tree["base_tree"] == "base-tree" and [t["path"] for t in tree["tree"]] == [
        "a/x.diff",
        "b.json",
    ]
    assert bodies[("POST", "/repos/acme/infra/git/commits")]["parents"] == ["base-sha"]
    assert bodies[("POST", "/repos/acme/infra/git/refs")] == {
        "ref": "refs/heads/trustmesh/fix",
        "sha": "new-commit",
    }
    assert bodies[("POST", "/repos/acme/infra/pulls")]["base"] == "trunk"
    assert fake.auth == {f"Bearer {TOKEN}"}


def test_rerun_moves_the_branch_and_updates_the_pr() -> None:
    fake = FakeGitHub(branch_exists=True, open_pr=12)
    with _client(fake) as client:
        result = open_pull_request(
            client,
            "acme/infra",
            files={"f": "x"},
            branch="tm",
            title="T",
            body="B",
            base="main",
        )
    assert (result.action, result.number) == ("updated", 12)
    assert ("PATCH", "/repos/acme/infra/git/refs/heads/tm") in fake.writes()
    assert ("PATCH", "/repos/acme/infra/pulls/12") in fake.writes()
    move = next(
        b for m, p, b in fake.calls if p.endswith("/refs/heads/tm") and m == "PATCH"
    )
    assert move == {"sha": "new-commit", "force": True}


def test_dry_run_sends_no_writes() -> None:
    fake = FakeGitHub()
    with _client(fake, dry_run=True) as client:
        result = open_pull_request(
            client, "acme/infra", files={"f": "x"}, branch="tm", title="T", body="B"
        )
    assert result.action == "planned" and len(result.planned) == 5
    assert fake.writes() == [] and fake.calls  # reads only
    offline = FakeGitHub()
    with _client(offline, dry_run=True, token=None) as client:
        result = open_pull_request(
            client, "acme/infra", files={"f": "x"}, branch="tm", title="T", body="B"
        )
    assert offline.calls == [] and "commit on main" in str(result.planned[2])


def test_errors_and_path_safety() -> None:
    fake = FakeGitHub(fail=("POST", "/pulls$", 422))
    with _client(fake) as client:
        with pytest.raises(GitHubError, match="422 nope"):
            open_pull_request(
                client, "acme/infra", files={"f": "x"}, branch="b", title="T", body="B"
            )
        for bad in ("../x", "/etc/x", "a\\b"):
            with pytest.raises(GitHubError, match="outside the repository"):
                open_pull_request(
                    client,
                    "acme/infra",
                    files={bad: "x"},
                    branch="b",
                    title="T",
                    body="B",
                )
        with pytest.raises(GitHubError, match="nothing to commit"):
            open_pull_request(
                client, "acme/infra", files={}, branch="b", title="T", body="B"
            )
        with pytest.raises(GitHubError, match="owner/name"):
            open_pull_request(
                client, "not a repo", files={"f": "x"}, branch="b", title="T", body="B"
            )
    text = FakeGitHub(fail=("GET", "^/repos/acme/infra$", 502))
    text.handle = lambda request: httpx.Response(502, text="bad gateway")  # type: ignore[method-assign]
    with _client(text) as client, pytest.raises(GitHubError, match="502 bad gateway"):
        client.get("/repos/acme/infra")


def test_sticky_comment() -> None:
    fake = FakeGitHub(
        comments=[{"id": n, "body": "other"} for n in range(100)]
        + [{"id": 555, "body": f"{MARKER}\nold"}]
    )
    with _client(fake) as client:
        assert upsert_comment(client, "acme/infra", 3, "new body") == "updated"
    patch = [(p, b) for m, p, b in fake.calls if m == "PATCH"]
    assert patch == [
        ("/repos/acme/infra/issues/comments/555", {"body": f"{MARKER}\nnew body"})
    ]
    fresh = FakeGitHub()
    with _client(fresh) as client:
        assert upsert_comment(client, "acme/infra", 3, f"{MARKER}\nhi") == "created"
    assert fresh.writes() == [("POST", "/repos/acme/infra/issues/3/comments")]
    with _client(FakeGitHub(), dry_run=True) as client:
        assert upsert_comment(client, "acme/infra", 3, "x") == "planned"


def test_patch_policy_document() -> None:
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Keep",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "iam:PassRole"],
                "Resource": "*",
            },
            {"Sid": "Drop", "Effect": "Allow", "Action": "iam:*", "Resource": "*"},
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"},
            {
                "Sid": "Only",
                "Effect": "Allow",
                "Action": "iam:CreateAccessKey",
                "Resource": "*",
            },
        ],
    }
    text = json.dumps(doc, indent=4) + "\n"
    edits = [
        PolicyEdit(EditKind.REMOVE_ACTION, "p", "Keep", action="IAM:PassRole"),
        PolicyEdit(EditKind.REMOVE_STATEMENT, "p", "Drop"),
        PolicyEdit(
            EditKind.SCOPE_RESOURCE, "p", "p#stmt2", resources=("arn:aws:iam::1:role/x",)
        ),
        PolicyEdit(EditKind.REMOVE_ACTION, "p", "Only", action="iam:CreateAccessKey"),
        PolicyEdit(EditKind.REMOVE_ACTION, "p", "Keep", action="ec2:RunInstances"),
        PolicyEdit(EditKind.REMOVE_STATEMENT, "p", "Ghost"),
    ]
    out, missed = patch_policy_document(text, edits)
    assert out.endswith("\n") and out.startswith('{\n    "Version"')
    statements = json.loads(out)["Statement"]
    assert statements == [
        {"Sid": "Keep", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Resource": "arn:aws:iam::1:role/x",
        },
    ]
    assert [e.sid for e in missed] == ["Keep", "Ghost"]
    single = json.dumps(
        {"Statement": {"Sid": "A", "Effect": "Allow", "Action": "x:Y", "Resource": "*"}}
    )
    out, _ = patch_policy_document(
        single, [PolicyEdit(EditKind.SCOPE_RESOURCE, "p", "A", resources=("a", "b"))]
    )
    assert json.loads(out)["Statement"]["Resource"] == ["a", "b"] and not out.endswith(
        "\n"
    )


def test_remediation_change(tmp_path: Path) -> None:
    from trustmesh.github.remediation import load_policy_map, remediation_change
    from trustmesh.ingest.fixture import load_environment
    from trustmesh.remediate import build_plan

    env = load_environment(Path("scenarios/starter-org/environment.json"))
    plan = build_plan(env)
    policy = "arn:aws:iam::111122223333:policy/ci-deployer-permissions"
    statements = [
        {
            "Sid": s.sid,
            "Effect": s.effect.value.title(),
            "Action": s.actions,
            "Resource": s.resources,
        }
        for s in env.policies[policy].statements
    ]
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "ci.json").write_text(
        json.dumps({"Version": "2012-10-17", "Statement": statements}, indent=2) + "\n",
        "utf-8",
    )
    mapping_file = tmp_path / "map.json"
    mapping_file.write_text(
        json.dumps(
            {
                policy: "policies/ci.json",
                "arn:aws:iam::111122223333:role/admin::trust": "missing.json",
            }
        ),
        "utf-8",
    )
    change = remediation_change(
        env, plan, policy_map=load_policy_map(mapping_file), root=tmp_path
    )
    assert change.in_place == ["policies/ci.json"]
    assert "PassAdminRole" not in change.files["policies/ci.json"]
    assert set(change.files) == {
        ".trustmesh/remediation/starter-org/remediation.json",
        ".trustmesh/remediation/starter-org/remediation.diff",
        "policies/ci.json",
    }
    assert (
        "## Changed in place" in change.body and "## Not applied in place" in change.body
    )
    assert [e.sid for e in change.unmatched] == ["AllowCiAssume"]
    bad = tmp_path / "bad.json"
    bad.write_text("[1]", "utf-8")
    with pytest.raises(ValueError, match="must map"):
        load_policy_map(bad)
