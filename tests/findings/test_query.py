"""Reachability queries: engine, CLI, API, and the TUI view."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from trustmesh.api import create_app
from trustmesh.cli.main import app
from trustmesh.graph import build_graph
from trustmesh.graph.model import GraphNode, IdentityGraph, NodeKind
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.ir.edges import EdgeConfidence, EdgeVerb, PermissionEdge
from trustmesh.reach.analyzer import admin_ids, analyze_graph
from trustmesh.reach.query import (
    UnknownNode,
    reach_to_dict,
    resolve_node,
    run_query,
    what_can,
    who_can_reach,
)
from trustmesh.store import Database

ROOT = Path(__file__).resolve().parents[2]
STARTER = ROOT / "scenarios" / "starter-org" / "environment.json"
ADMIN = "arn:aws:iam::111122223333:role/admin"
ALICE = "arn:aws:iam::111122223333:user/alice"
LAKE = "arn:aws:s3:::acme-data-lake"
ROOTX = "arn:aws:iam::999988887777:root"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
BOX = re.compile("[\u2500-\u257f]")


@pytest.fixture(scope="module")
def starter() -> tuple[IdentityGraph, Any]:
    env = build_starter_org()
    admins = admin_ids(env)
    return build_graph(env), (lambda n: n in admins)


def test_who_can_reach_a_resource_includes_routes_through_admins(starter: Any) -> None:
    graph, is_admin = starter
    hits = {h.node_id: h for h in who_can_reach(graph, LAKE, is_admin).hits}
    assert hits[ALICE].hops == 1 and hits[ALICE].via[0].verb is EdgeVerb.CAN_ACCESS
    assert hits[ADMIN].admin and hits[ADMIN].hops == 0
    # The external account reaches the bucket through partner-access, an admin.
    assert hits[ROOTX].via[0].verb is EdgeVerb.CAN_ASSUME


def test_who_can_reach_agrees_with_sensitive_access(starter: Any) -> None:
    graph, is_admin = starter
    env = build_starter_org()
    result = analyze_graph(env, graph)
    for access in result.sensitive_access:
        hits = {
            h.node_id for h in who_can_reach(graph, access.resource_arn, is_admin).hits
        }
        assert access.source_id in hits


def test_who_can_reach_an_identity(starter: Any) -> None:
    graph, is_admin = starter
    result = who_can_reach(graph, ADMIN, is_admin)
    hits = {h.node_id: h for h in result.hits}
    assert hits["arn:aws:iam::111122223333:role/ci-deployer"].hops == 1
    assert [e.dst for e in hits[ALICE].via][-1] == ADMIN
    assert ADMIN not in hits


def test_what_can(starter: Any) -> None:
    graph, is_admin = starter
    result = what_can(graph, ALICE, is_admin)
    assert result.admin
    kinds = {h.node_id: h.kind for h in result.hits}
    assert kinds[ADMIN] == "identity" and kinds[LAKE] == "resource"
    secrets = [h for h in result.resources if h.sensitivity == "secrets"]
    assert secrets and secrets[0].via[-1].dst == ADMIN  # reached by becoming admin
    lake = next(h for h in result.resources if h.node_id == LAKE)
    assert lake.hops == 1  # the shortest route wins


def test_what_can_from_a_dead_end(starter: Any) -> None:
    graph, is_admin = starter
    result = what_can(graph, LAKE, is_admin)
    assert result.hits == [] and not result.admin


def test_self_escalation_and_conditional_edges() -> None:
    graph = IdentityGraph()
    for node in ("a", "b"):
        graph.add_node(GraphNode(node, NodeKind.IDENTITY, node))
    graph.add_node(GraphNode("r", NodeKind.RESOURCE, "r", {"sensitivity": "pii"}))
    graph.add_edge(
        PermissionEdge(
            src="a",
            dst="b",
            verb=EdgeVerb.CAN_ASSUME,
            action="sts:AssumeRole",
            confidence=EdgeConfidence.CONDITIONAL,
        )
    )
    graph.add_edge(
        PermissionEdge(
            src="b",
            dst="b",
            verb=EdgeVerb.CAN_ATTACH_POLICY_TO,
            action="iam:AttachRolePolicy",
        )
    )
    graph.add_edge(
        PermissionEdge(src="b", dst="r", verb=EdgeVerb.CAN_ACCESS, action="s3:GetObject")
    )
    result = what_can(graph, "a", lambda n: False)
    assert result.admin
    r = next(h for h in result.hits if h.node_id == "r")
    assert r.conditional and r.hops == 2 and r.sensitivity == "pii"
    data = reach_to_dict(result, graph)
    assert data["count"] == 2 and data["hits"][-1]["via"][0]["dst_label"] == "b"
    back = who_can_reach(graph, "r", lambda n: False)
    assert [h.node_id for h in back.hits] == ["b", "a"]


def test_resolve_node(starter: Any) -> None:
    graph, _ = starter
    assert resolve_node(graph, ADMIN) == ADMIN
    assert resolve_node(graph, "alice") == ALICE
    assert resolve_node(graph, "ACME-DATA-LAKE") == LAKE
    with pytest.raises(UnknownNode, match="no node named"):
        resolve_node(graph, "nobody")
    graph2 = IdentityGraph()
    graph2.add_node(GraphNode("arn:x:role/dup", NodeKind.IDENTITY, "dup"))
    graph2.add_node(GraphNode("arn:y:role/dup", NodeKind.IDENTITY, "dup"))
    with pytest.raises(UnknownNode, match="matches 2 nodes"):
        resolve_node(graph2, "dup")
    with pytest.raises(UnknownNode):
        run_query(graph2, "what-can", "missing", lambda n: False)


# -- CLI --------------------------------------------------------------------------


def _plain(text: str) -> str:
    # Drop colour codes and the error box Rich draws (it wraps on narrow CI
    # terminals, so its borders can land inside a sentence).
    text = BOX.sub(" ", ANSI.sub("", text))
    return " ".join(text.split())


def test_cli_queries() -> None:
    runner = CliRunner()
    text = runner.invoke(
        app,
        ["query", "who-can-reach", str(STARTER), "acme-data-lake"],
        env={"COLUMNS": "160"},
    )
    assert text.exit_code == 0, text.output
    assert "5 principal(s) can reach acme-data-lake" in _plain(text.output)
    data = json.loads(
        runner.invoke(
            app, ["query", "what-can", str(STARTER), "alice", "-f", "json"]
        ).output
    )
    assert data["admin"] and data["subject"] == ALICE
    md = runner.invoke(
        app, ["query", "what-can", str(STARTER), "alice", "-f", "md"]
    ).output
    assert md.startswith("# alice can reach") and "| Node |" in md
    missing = runner.invoke(app, ["query", "what-can", str(STARTER), "nobody"])
    assert missing.exit_code == 2 and "no node named" in _plain(missing.output)
    bad = runner.invoke(app, ["query", "what-can", str(STARTER), "alice", "-f", "xml"])
    assert bad.exit_code == 2
    empty = runner.invoke(
        app, ["query", "what-can", str(STARTER), LAKE], env={"COLUMNS": "160"}
    )
    assert empty.exit_code == 0 and "nothing" in empty.output


# -- API --------------------------------------------------------------------------


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    db = Database(url=f"sqlite:///{tmp_path / 'q.db'}")
    client = TestClient(create_app(db=db, synchronous=True))
    client.post(
        "/environments",
        json=build_starter_org().model_dump(mode="json", exclude_none=True),
    )
    return client


def test_api_query(client: TestClient) -> None:
    url = "/environments/starter-org/query/reach"
    who = client.get(url, params={"target": "acme-data-lake"})
    assert who.status_code == 200 and who.json()["count"] == 5
    what = client.get(url, params={"source": ALICE})
    assert what.status_code == 200 and what.json()["admin"]
    assert client.get(url).status_code == 400
    assert client.get(url, params={"target": "a", "source": "b"}).status_code == 400
    assert client.get(url, params={"target": "nobody"}).status_code == 404
    assert (
        client.get("/environments/nope/query/reach", params={"target": "a"}).status_code
        == 404
    )


def test_api_report_has_fingerprints(client: TestClient) -> None:
    body = client.get("/environments/starter-org/report").json()
    assert all(len(f["fingerprint"]) == 32 for f in body["findings"])


# -- TUI --------------------------------------------------------------------------


def test_tui_query_view(tmp_path: Path) -> None:
    pytest.importorskip("textual")
    from textual.widgets import DataTable, Input

    from trustmesh.tui.app import TrustMeshApp
    from trustmesh.tui.panes import QueryPane
    from trustmesh.tui.source import FileSource, StaticSource
    from trustmesh.views import build_view

    source = FileSource(STARTER)
    view = build_view(source.report())

    async def run() -> None:
        app_ = TrustMeshApp(source, view, pulse=False, export_dir=tmp_path)
        async with app_.run_test(size=(140, 44)) as pilot:
            await pilot.press("9", "slash")
            assert isinstance(app_.focused, Input)
            await pilot.press(*"acme-data-lake", "enter")
            await pilot.pause()
            table = app_.query_one("#query-table", DataTable)
            assert table.row_count == 5 and app_.focused is table
            await pilot.press("down")
            assert "can-access" not in str(app_.query_one("#query-detail").render())
            await pilot.press("t")  # what-can acme-data-lake: nothing
            await pilot.pause()
            assert (
                app_.query_one(QueryPane).direction == "what-can" and table.row_count == 0
            )
            app_.query_one("#query-input", Input).value = "alice"
            await pilot.press("t", "t")  # back and forth re-runs the query
            await pilot.pause()
            assert "can become admin-equivalent" in str(
                app_.query_one("#query-summary").render()
            )
            app_.query_one("#query-input", Input).value = "nobody"
            await pilot.press("slash", "enter")
            await pilot.pause()
            assert "no node named" in str(app_.query_one("#query-summary").render())

        static = TrustMeshApp(
            StaticSource(source.report()), view, pulse=False, export_dir=tmp_path
        )
        async with static.run_test(size=(140, 44)) as pilot:
            await pilot.press("9", "slash", *"alice", "enter")
            await pilot.pause()
            assert "need an environment file" in str(
                static.query_one("#query-summary").render()
            )

    asyncio.run(run())


def test_api_source_query(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("textual")
    import io
    import urllib.request

    from trustmesh.tui.source import ApiSource, SourceError

    seen: list[str] = []

    class Resp(io.BytesIO):
        def __enter__(self) -> Resp:
            return self

        def __exit__(self, *a: object) -> None:
            pass

    def urlopen(request: urllib.request.Request, timeout: float = 0) -> Resp:
        seen.append(request.full_url)
        body = {"hits": []} if "target=" in request.full_url else {"bad": 1}
        return Resp(json.dumps(body).encode())

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    source = ApiSource("http://api.test", "e 1")
    assert source.query("who-can-reach", "role/admin x") == {"hits": []}
    assert (
        seen[0] == "http://api.test/environments/e%201/query/reach?target=role%2Fadmin+x"
    )
    with pytest.raises(SourceError, match="not a query result"):
        source.query("what-can", "alice")
