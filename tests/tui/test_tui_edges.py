"""TUI interactions the main pilot tests do not reach: search fallbacks, empty
states, rows without keys, and edits without rationale."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from textual.widgets import DataTable, Input

from tests.tui.conftest import STARTER, pilot
from tests.tui.test_app import SIZE, make_app
from trustmesh.tui.canvas import GraphCanvas, make_view
from trustmesh.tui.panes import (
    CompliancePane,
    ExplorerPane,
    FindingsPane,
    PoliciesPane,
    QueryPane,
    RemediationPane,
    TimelinePane,
)
from trustmesh.tui.source import FileSource, StaticSource
from trustmesh.views import Finding, ReportView, build_view

NO_KEY = SimpleNamespace(row_key=SimpleNamespace(value=None))


def _empty() -> ReportView:
    return build_view(
        {"environment_id": "empty", "graph": {"nodes": [], "edges": []}, "findings": []}
    )


@pilot
async def test_search_falls_back_to_findings_and_filters(
    starter_view: ReportView, tmp_path: Path
) -> None:
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("1", "slash")  # the dashboard has no search of its own
        await pilot.pause()
        assert app.current() == "findings"
        assert isinstance(app.focused, Input)
        await pilot.press(*"zzzz-no-such-finding")
        await pilot.pause()
        assert app.query_one("#findings-table", DataTable).row_count == 0
        await pilot.press("enter")
        await pilot.pause()
        assert isinstance(app.focused, DataTable)


@pilot
async def test_conditional_rows_and_rows_without_keys(
    starter_view: ReportView, tmp_path: Path
) -> None:
    first = starter_view.findings[0]
    steps = tuple(dataclasses.replace(s, conditional=True) for s in first.steps)
    starter_view.findings[0] = dataclasses.replace(first, steps=steps)
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2")
        await pilot.pause()
        table = app.query_one("#findings-table", DataTable)
        assert any("(conditional)" in str(cell) for cell in table.get_row_at(0))
        for pane in (
            FindingsPane,
            RemediationPane,
            PoliciesPane,
            QueryPane,
            CompliancePane,
        ):
            handler = getattr(app.query_one(pane), "on_data_table_row_selected", None)
            handler = handler or app.query_one(pane).on_data_table_row_highlighted
            handler(NO_KEY)  # nothing to open, nothing raised
        assert app.current() == "findings"


@pilot
async def test_explorer_search_and_close(
    starter_view: ReportView, tmp_path: Path
) -> None:
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("4", "slash")
        await pilot.pause()
        assert app.focused is app.query_one("#explorer-search", Input)
        pane = app.query_one(ExplorerPane)
        pane.on_input_submitted(SimpleNamespace(value="   "))  # type: ignore[arg-type]
        await pilot.press(*"alice", "enter")
        await pilot.pause()
        await pilot.press("slash", "escape")
        await pilot.pause()
        assert app.focused is app.query_one("#explorer-canvas", GraphCanvas)


@pilot
async def test_policies_and_query_inputs(
    starter_view: ReportView, tmp_path: Path
) -> None:
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("8", "slash")
        await pilot.pause()
        assert app.focused is app.query_one("#policies-search", Input)
        app.show("query")
        await pilot.pause()
        app.action_search()
        await pilot.pause()
        assert app.focused is app.query_one("#query-input", Input)
        await pilot.pause()
        query = app.query_one(QueryPane)
        before = query.direction
        query.action_toggle_direction()  # with nothing typed, toggling runs no query
        assert query.direction != before
        query.on_input_submitted(SimpleNamespace(value="  "))  # type: ignore[arg-type]
        query._hits = [{"node_id": "admin-role", "admin": True}, {"node_id": "x"}]
        query._detail(0)
        assert "reaches everything" in str(app.query_one("#query-detail").render())
        query._detail(1)
        assert "Direct." in str(app.query_one("#query-detail").render())


@pilot
async def test_compliance_frameworks_and_unknown_findings(
    starter_report: dict[str, Any], tmp_path: Path
) -> None:
    view = build_view(starter_report)
    del view.findings[0]  # still in the raw report, so controls reference it
    app = make_app(view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("0")
        await pilot.pause()
        pane = app.query_one(CompliancePane)
        first = pane.framework_index
        await pilot.press("t")
        await pilot.pause()
        assert pane.framework_index != first
        pane._detail(None)
        assert "No controls." in str(app.query_one("#compliance-detail").render())
        for control in pane.current()["results"]:
            pane._detail(control["id"])


@pilot
async def test_edits_without_rationale(starter_view: ReportView, tmp_path: Path) -> None:
    starter_view.edits = [
        dataclasses.replace(e, rationale="") for e in starter_view.edits
    ]
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("6", "down", "e")
        await pilot.pause()
        assert (tmp_path / "out" / "PR.md").exists()


@pilot
async def test_empty_views_ignore_navigation(tmp_path: Path) -> None:
    app = make_app(_empty(), tmp_path, source=StaticSource({}), timeline=[])
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("7")
        before = app.query_one(TimelinePane).index
        await pilot.press("left", "home")
        assert app.query_one(TimelinePane).index == before
        await pilot.press("4", "f")
        await pilot.pause()


def test_unmounted_widgets_do_nothing() -> None:
    pane = CompliancePane()
    pane.watch_framework_index()
    canvas = GraphCanvas()
    canvas.action_orbit(1, 0)
    canvas.action_zoom(0.5)
    canvas.action_reset()
    assert canvas.view is None


def test_mouse_wheel_zooms_and_replays_aim_only_at_drawn_nodes(
    starter_view: ReportView,
) -> None:
    canvas = GraphCanvas(make_view(starter_view))
    assert canvas.view is not None
    distance = canvas.view.camera.distance
    canvas.on_mouse_scroll_up(None)  # type: ignore[arg-type]
    assert canvas.view.camera.distance < distance
    canvas.on_mouse_scroll_down(None)  # type: ignore[arg-type]
    ghost = Finding("g", "low", 1.0, 1.0, "nowhere", "nothing", "reach-admin", (), (), "")
    ghost = dataclasses.replace(
        ghost,
        steps=(
            dataclasses.replace(
                starter_view.findings[0].steps[0], src="not-drawn", dst="also-not"
            ),
        ),
    )
    assert make_view(starter_view, [ghost]).camera is not None
    assert FileSource(STARTER).report()["environment_id"]


@pilot
async def test_export_from_anywhere(starter_view: ReportView, tmp_path: Path) -> None:
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.pause()
        app.action_export()
        await pilot.pause()
        assert (tmp_path / "out" / "PR.md").exists()
