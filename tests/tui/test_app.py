"""The terminal UI, driven headlessly with Textual's pilot."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

import pytest
from textual.widgets import DataTable, Input, TabbedContent

from tests.tui.conftest import ROOT, STARTER, pilot
from trustmesh.tui.app import SCREENS, TrustMeshApp, TrustMeshCommands, screen_key
from trustmesh.tui.canvas import GraphCanvas
from trustmesh.tui.panes import (
    ExplorerPane,
    FindingsPane,
    PathPane,
    PoliciesPane,
    RemediationPane,
    TimelinePane,
)
from trustmesh.tui.source import FileSource, SourceError, StaticSource
from trustmesh.views import ReportView, build_view

SIZE = (140, 44)


def make_app(view: ReportView, tmp_path: Path, **kw: Any) -> TrustMeshApp:
    source = kw.pop("source", None) or FileSource(STARTER)
    return TrustMeshApp(
        source,
        view,
        timeline=kw.pop("timeline", source.timeline("starter-org")),
        pulse=kw.pop("pulse", False),
        export_dir=tmp_path / "out",
        **kw,
    )


def test_every_web_console_view_has_a_tui_screen() -> None:
    console = (ROOT / "frontend" / "src" / "pages" / "Console.tsx").read_text("utf-8")
    nav = console[
        console.index("const NAV") : console.index("];", console.index("const NAV"))
    ]
    web = set(re.findall(r'id: "([a-z0-9]+)"', nav))
    assert web, "could not read the console's NAV list"
    # The web "reach" view is the TUI's query screen. Schedules, integrations and
    # the audit log are live-API administration screens (the CLI has `trustmesh
    # schedule`), not views of a report, so the TUI does not mirror them.
    aliases = {"reach": "query"}
    api_admin = {"operations", "audit"}
    assert api_admin <= web, "the console's API admin views were renamed"
    web = {aliases.get(view, view) for view in web - api_admin}
    tui = {pane_id for pane_id, _, _ in SCREENS}
    assert web <= tui, f"web views without a TUI screen: {sorted(web - tui)}"
    # The policy inspector is a web component rather than a nav view.
    assert (ROOT / "frontend" / "src" / "components" / "PolicyInspector.tsx").exists()
    assert "policies" in tui and "dashboard" in tui


@pilot
async def test_number_keys_switch_views(starter_view: ReportView, tmp_path: Path) -> None:
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        for i, (pane_id, _, _) in enumerate(SCREENS, 1):
            await pilot.press(screen_key(i))
            await pilot.pause()
            assert app.query_one(TabbedContent).active == pane_id
            assert app.focused is not None


@pilot
async def test_findings_search_filter_and_open(
    starter_view: ReportView, tmp_path: Path
) -> None:
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2", "slash")
        assert isinstance(app.focused, Input)
        await pilot.press(*"passrole")
        table = app.query_one("#findings-table", DataTable)
        assert table.row_count == 2
        await pilot.press("escape")
        assert table.row_count == 6 and app.focused is table
        await pilot.press("s")  # filter: critical
        assert app.query_one(FindingsPane).severity == "critical" and table.row_count == 6
        await pilot.press("s")  # high or worse
        await pilot.press("enter")
        await pilot.pause()
        assert app.current() == "path3d"
        assert app.query_one(PathPane).finding_id == starter_view.findings[0].id


@pilot
async def test_path_view_steps_and_inspects(
    starter_view: ReportView, tmp_path: Path
) -> None:
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("3")
        pane = app.query_one(PathPane)
        ids = [f.id for f in starter_view.findings]
        assert pane.finding_id == ids[0]
        await pilot.press("right_square_bracket")
        assert pane.finding_id == ids[1]
        await pilot.press("left_square_bracket", "left_square_bracket")
        assert pane.finding_id == ids[-1]
        canvas = app.query_one("#path-canvas", GraphCanvas)
        assert canvas.view is not None and len(canvas.view.scene.keys) > 0
        await pilot.press("i")
        await pilot.pause()
        assert app.current() == "policies"
        policies = app.query_one(PoliciesPane)
        assert policies.query_one(Input).value == ids[-1]
        assert app.query_one("#policies-table", DataTable).row_count >= 1


@pilot
async def test_explorer_orbit_zoom_focus_and_search(
    starter_view: ReportView, tmp_path: Path
) -> None:
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("4")
        canvas = app.query_one("#explorer-canvas", GraphCanvas)
        assert canvas.view is not None and app.focused is canvas
        start = canvas.view.camera
        await pilot.press("left", "up")
        assert (
            canvas.view.camera.yaw != start.yaw
            and canvas.view.camera.pitch != start.pitch
        )
        distance = canvas.view.camera.distance
        await pilot.press("plus")
        assert canvas.view.camera.distance < distance
        await pilot.press("minus", "minus")
        assert canvas.view.camera.distance > distance
        await pilot.press("f")
        assert canvas.view.focus is not None
        await pilot.press("r")
        assert canvas.view.focus is None
        await pilot.press("slash", *"admin", "enter")
        await pilot.pause()
        key = canvas.view.scene.keys[canvas.view.focus or 0]
        assert key.endswith("role/admin") and app.focused is canvas
        await pilot.press("slash", *"zzz", "enter")
        assert "No node matches" in str(app.query_one("#explorer-status").render())
        assert not app.query_one(ExplorerPane).focus_key("arn:nope")
        # Dragging orbits, the wheel zooms.
        yaw = canvas.view.camera.yaw
        await pilot.mouse_down(canvas, offset=(30, 10))
        await pilot.hover(canvas, offset=(40, 12))
        await pilot.mouse_up(canvas, offset=(40, 12))
        assert canvas.view.camera.yaw != yaw


@pilot
async def test_remediation_toggle_and_export(
    starter_view: ReportView, tmp_path: Path
) -> None:
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("6")
        pane = app.query_one(RemediationPane)
        assert pane.after
        assert "AFTER" in str(app.query_one("#remediation-summary").render())
        await pilot.press("b")
        assert not pane.after and "BEFORE" in str(
            app.query_one("#remediation-summary").render()
        )
        await pilot.press("down")
        assert "AllowCiAssume" in str(app.query_one("#remediation-diff").render())
        await pilot.press("e")
        await pilot.pause()
        out = tmp_path / "out"
        assert (out / "PR.md").read_text("utf-8").startswith("# TrustMesh remediation")
        assert "remove-statement" in (out / "trustmesh-remediation.json").read_text(
            "utf-8"
        )


@pilot
async def test_timeline_scrub(starter_view: ReportView, tmp_path: Path) -> None:
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("7")
        pane = app.query_one(TimelinePane)
        last = len(app.timeline) - 1
        assert pane.index == last and app.focused is pane
        await pilot.press("left", "left")
        assert pane.index == last - 2
        await pilot.press("home")
        assert pane.index == 0
        await pilot.press("left")
        assert pane.index == 0
        await pilot.press("end", "right")
        assert pane.index == last


@pilot
async def test_empty_report_and_no_timeline(tmp_path: Path) -> None:
    empty = build_view(
        {"environment_id": "empty", "graph": {"nodes": [], "edges": []}, "findings": []}
    )
    app = make_app(empty, tmp_path, source=StaticSource({}), timeline=[])
    async with app.run_test(size=SIZE) as pilot:
        for key in "12345678":
            await pilot.press(key)
            await pilot.pause()
        assert "No timeline" in str(app.query_one("#timeline-body").render())
        await pilot.press("3", "right_square_bracket", "i")
        assert app.query_one(PathPane).finding_id is None


@pilot
async def test_reload(
    starter_view: ReportView, tmp_path: Path, starter_report: dict[str, Any]
) -> None:
    trimmed = dict(starter_report, findings=starter_report["findings"][:2])
    source = StaticSource(trimmed, label="static")
    app = make_app(starter_view, tmp_path, source=source)
    async with app.run_test(size=SIZE) as pilot:
        await pilot.press("2", "ctrl+r")
        await pilot.pause()
        assert len(app.report.findings) == 2
        assert app.query_one("#findings-table", DataTable).row_count == 2

        def broken() -> dict[str, Any]:
            raise SourceError("gone")

        source.report = broken  # type: ignore[method-assign]
        await pilot.press("ctrl+r")
        await pilot.pause()
        assert len(app.report.findings) == 2  # the old report stays


@pilot
async def test_command_palette_commands(starter_view: ReportView, tmp_path: Path) -> None:
    app = make_app(starter_view, tmp_path)
    async with app.run_test(size=SIZE) as pilot:
        provider = TrustMeshCommands(app.screen)
        names = [name for name, _, _ in provider._commands()]
        assert "Go to Remediation" in names
        assert any(name.startswith("Open critical 100 tm-fa58b11ee9") for name in names)
        hits = [hit async for hit in provider.search("remediation")]
        assert hits
        discovered = [hit async for hit in provider.discover()]
        assert len(discovered) == len(SCREENS) + 3
        {n: c for n, c, _ in provider._commands()}["Go to Timeline"]()
        await pilot.pause()
        assert app.current() == "timeline"


@pilot
async def test_animation_advances_only_on_the_path_view(
    starter_view: ReportView, tmp_path: Path
) -> None:
    app = make_app(starter_view, tmp_path, pulse=True)
    async with app.run_test(size=SIZE) as pilot:
        # Under load the screens may still be mounting: wait for the canvas.
        deadline = time.monotonic() + 20
        while not app.query("#path-canvas") and time.monotonic() < deadline:
            await pilot.pause(0.05)
        canvas = app.query_one("#path-canvas", GraphCanvas)
        app._tick()
        assert canvas.frame_time == 0.0
        await pilot.press("3")
        app._tick()
        assert canvas.frame_time > 0.0


def test_tui_command_errors() -> None:
    from typer.testing import CliRunner

    from trustmesh.cli.main import app as cli

    runner = CliRunner()
    assert runner.invoke(cli, ["tui"]).exit_code == 2
    assert runner.invoke(cli, ["tui", "--api", "http://x"]).exit_code == 2
    assert (
        runner.invoke(
            cli, ["tui", str(STARTER), "--api", "http://x", "--env", "e"]
        ).exit_code
        == 2
    )
    assert runner.invoke(cli, ["tui", str(STARTER), "--renderer", "kitty"]).exit_code == 2
    assert runner.invoke(cli, ["tui", "missing.json"]).exit_code == 2
    assert runner.invoke(cli, ["tui", "--api", "ftp://x", "--env", "e"]).exit_code == 2


def test_tui_command_runs_the_app(monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from trustmesh.cli.main import app as cli

    ran: list[TrustMeshApp] = []
    monkeypatch.setattr(TrustMeshApp, "run", lambda self: ran.append(self))
    result = CliRunner().invoke(cli, ["tui", str(STARTER), "--renderer", "braille"])
    assert result.exit_code == 0, result.output
    assert ran[0].renderer == "braille" and len(ran[0].report.findings) == 6
    assert ran[0].timeline
