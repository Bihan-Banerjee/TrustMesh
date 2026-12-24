"""The interactive terminal UI: ``trustmesh tui``.

It mirrors the web console. :data:`SCREENS` maps every console view id (see
``frontend/src/pages/Console.tsx``) to a pane here, and a test keeps the two in
step, so a view added to the web console fails CI until the TUI has it too.
"""

from __future__ import annotations

from collections.abc import Iterator
from functools import partial
from pathlib import Path
from typing import Any, ClassVar

from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.command import Hit, Hits, Provider
from textual.widgets import Footer, Header, TabbedContent, TabPane

from trustmesh.tui.canvas import GraphCanvas
from trustmesh.tui.panes import (
    CompliancePane,
    DashboardPane,
    ExplorerPane,
    FindingsPane,
    Pane,
    PathPane,
    PoliciesPane,
    QueryPane,
    RemediationPane,
    SensitivePane,
    TimelinePane,
)
from trustmesh.tui.source import Source, SourceError
from trustmesh.views import ReportView, build_view

# (pane id, tab title, pane class). The ids of the web console's views are kept as
# they are, so the parity test can compare them directly.
SCREENS: list[tuple[str, str, type[Pane]]] = [
    ("dashboard", "Dashboard", DashboardPane),
    ("findings", "Findings", FindingsPane),
    ("path3d", "Attack path", PathPane),
    ("explorer", "3D explorer", ExplorerPane),
    ("sensitive", "Sensitive", SensitivePane),
    ("remediation", "Remediation", RemediationPane),
    ("timeline", "Timeline", TimelinePane),
    ("policies", "Policies", PoliciesPane),
    ("query", "Query", QueryPane),
    ("compliance", "Compliance", CompliancePane),
]


def screen_key(position: int) -> str:
    """The number key for the 1-based `position`-th screen (the tenth is 0)."""

    return str(position % 10)


ANIMATION_FPS = 8


class TrustMeshCommands(Provider):
    """Command palette (Ctrl+P): go to a view, open a finding, export, reload."""

    def _commands(self) -> Iterator[tuple[str, Any, str]]:
        app = self.app
        assert isinstance(app, TrustMeshApp)
        for pane_id, title, _ in SCREENS:
            yield (
                f"Go to {title}",
                partial(app.show, pane_id),
                f"Switch to the {title} view",
            )
        for f in app.report.findings:
            yield (
                f"Open {f.severity} {f.risk:.0f} {f.id}: "
                f"{app.report.name_of(f.source)} -> {app.report.name_of(f.target)}",
                partial(app.open_finding, f.id),
                "Show the attack path, its policy statements, and a 3D replay",
            )
        yield (
            "Export remediation PR files",
            app.action_export,
            f"Write them to {app.export_dir}",
        )
        yield (
            "Reload the report",
            app.action_reload,
            f"Load again from {app.source.label}",
        )

    async def discover(self) -> Hits:
        for name, callback, help_text in list(self._commands())[: len(SCREENS) + 3]:
            yield Hit(1.0, name, callback, help=help_text)

    async def search(self, query: str) -> Hits:
        matcher = self.matcher(query)
        for name, callback, help_text in self._commands():
            score = matcher.match(name)
            if score > 0:
                yield Hit(score, matcher.highlight(name), callback, help=help_text)


class TrustMeshApp(App[None]):
    TITLE = "TrustMesh"
    COMMANDS = App.COMMANDS | {TrustMeshCommands}
    CSS = """
    TabPane { padding: 0 1; }
    #findings-summary, #sensitive-summary, #remediation-summary, #explorer-status, #compliance-summary { height: auto; margin: 0 0 1 0; }
    #compliance-table { width: 44; }
    #compliance-detail { padding: 0 1; }
    #path-detail { width: 2fr; min-width: 40; }
    #path-canvas { width: 3fr; }
    #remediation-table, #policies-table { width: 2fr; }
    #remediation-diff-scroll { width: 3fr; padding: 0 1; }
    Input { margin: 0 0 1 0; }
    """
    BINDINGS: ClassVar[list[BindingType]] = [
        *(
            Binding(screen_key(i), f"show('{pane_id}')", title, show=False)
            for i, (pane_id, title, _) in enumerate(SCREENS, 1)
        ),
        Binding("slash", "search", "Search"),
        Binding("ctrl+r", "reload", "Reload"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(
        self,
        source: Source,
        report: ReportView,
        *,
        timeline: list[dict[str, Any]] | None = None,
        renderer: str = "halfblock",
        color: str = "truecolor",
        pulse: bool = True,
        export_dir: Path | None = None,
    ) -> None:
        super().__init__()
        self.source = source
        self.report = report
        self.timeline = timeline or []
        self.renderer = renderer
        self.color = color
        self.pulse = pulse
        self.export_dir = export_dir or Path("trustmesh-remediation")
        # One title, no subtitle: Textual joins the two with an em dash.
        self.title = f"TrustMesh: {report.name}  ({source.label})"

    def compose(self) -> ComposeResult:
        yield Header()
        with TabbedContent(initial="dashboard"):
            for i, (pane_id, title, cls) in enumerate(SCREENS, 1):
                with TabPane(f"{screen_key(i)} {title}", id=pane_id):
                    yield cls(id=f"{pane_id}-pane")
        yield Footer()

    def on_mount(self) -> None:
        if self.pulse:
            self.set_interval(1 / ANIMATION_FPS, self._tick)

    def _tick(self) -> None:
        # Pulse the attack path only while its view is on screen. The timer can
        # fire while the screen is still mounting or already shutting down, when
        # the tabs or the canvas may be missing: skip that tick.
        tabs = self.query(TabbedContent)
        if not tabs or tabs.first().active != "path3d":
            return
        for canvas in self.query("#path-canvas").results(GraphCanvas):
            canvas.frame_time = (canvas.frame_time + 1 / ANIMATION_FPS) % 60.0

    # -- navigation -----------------------------------------------------------

    def current(self) -> str:
        return str(self.query_one(TabbedContent).active)

    def pane(self, pane_id: str) -> Pane:
        return self.query_one(f"#{pane_id}-pane", Pane)

    def action_show(self, pane_id: str) -> None:
        self.show(pane_id)

    def show(self, pane_id: str) -> None:
        self.query_one(TabbedContent).active = pane_id
        pane = self.pane(pane_id)
        # Focus the first thing in the pane that takes keys, in screen order.
        if pane.can_focus:
            pane.focus()
            return
        for target in list(pane.query("DataTable, GraphCanvas, VerticalScroll"))[:1]:
            target.focus()

    def open_finding(self, finding_id: str) -> None:
        self.query_one(PathPane).finding_id = finding_id
        self.show("path3d")

    def inspect_policies(self, finding_id: str) -> None:
        self.query_one(PoliciesPane).show_finding(finding_id)
        self.show("policies")

    def action_search(self) -> None:
        if not self.pane(self.current()).focus_search():
            self.query_one(TabbedContent).active = "findings"
            self.query_one(FindingsPane).focus_search()

    def action_export(self) -> None:
        self.query_one(RemediationPane).action_export()

    def action_reload(self) -> None:
        try:
            self.report = build_view(self.source.report())
        except SourceError as exc:
            self.notify(str(exc), title="Reload failed", severity="error")
            return
        for pane_id, _, _ in SCREENS:
            self.pane(pane_id).refresh_data()
        self.notify(f"{len(self.report.findings)} attack paths", title="Reloaded")
