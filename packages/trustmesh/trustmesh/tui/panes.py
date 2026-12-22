"""The TUI's panes, one per web console view plus the dashboard and policies."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, cast

from rich.console import Group
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.reactive import reactive
from textual.widgets import DataTable, Input, Static

from trustmesh.cli.views import SEVERITY_STYLE, dashboard_renderable, path_tree
from trustmesh.tui.canvas import GraphCanvas, make_view
from trustmesh.views import SEVERITIES, Finding, ReportView, edit_diff, statement_lines

if TYPE_CHECKING:
    from trustmesh.tui.app import TrustMeshApp


class Pane(Vertical):
    """A pane that can reach the app's report and be asked to focus its search."""

    @property
    def tm(self) -> TrustMeshApp:
        return cast("TrustMeshApp", self.app)

    @property
    def report(self) -> ReportView:
        return self.tm.report

    def focus_search(self) -> bool:
        return False

    def refresh_data(self) -> None:
        """Rebuild from ``self.report`` after a reload."""


def _severity(level: str) -> Text:
    return Text(level, style=SEVERITY_STYLE.get(level, ""))


# -- dashboard ------------------------------------------------------------------


class DashboardPane(Pane):
    def compose(self) -> ComposeResult:
        with VerticalScroll():
            yield Static(id="dashboard-body")

    def on_mount(self) -> None:
        self.refresh_data()

    def refresh_data(self) -> None:
        self.query_one("#dashboard-body", Static).update(
            dashboard_renderable(self.report, 8)
        )


# -- findings -------------------------------------------------------------------


class FindingsPane(Pane):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("s", "cycle_severity", "Severity filter"),
        Binding("escape", "clear_search", "Clear", show=False),
    ]

    severity: reactive[str] = reactive("all")

    def compose(self) -> ComposeResult:
        yield Input(
            placeholder="Search findings: name, ARN, technique, id  (press /)",
            id="findings-search",
        )
        yield Static(id="findings-summary")
        yield DataTable(id="findings-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns("risk", "severity", "from", "to", "how", "id")
        self.refresh_data()

    def focus_search(self) -> bool:
        self.query_one("#findings-search", Input).focus()
        return True

    def matching(self) -> list[Finding]:
        query = self.query_one("#findings-search", Input).value
        found = self.report.search(query)
        if self.severity != "all":
            limit = SEVERITIES.index(self.severity)
            found = [f for f in found if SEVERITIES.index(f.severity) <= limit]
        # Grouped by severity, then by risk within a group.
        return sorted(found, key=lambda f: (SEVERITIES.index(f.severity), -f.risk, f.id))

    def refresh_data(self) -> None:
        table = self.query_one(DataTable)
        table.clear()
        rows = self.matching()
        for f in rows:
            how = " > ".join(s.verb_label for s in f.steps)
            if f.conditional:
                how += " (conditional)"
            table.add_row(
                f"{f.risk:.0f}",
                _severity(f.severity),
                self.report.name_of(f.source),
                self.report.name_of(f.target),
                how,
                f.id,
                key=f.id,
            )
        groups = ", ".join(
            f"{sum(1 for f in rows if f.severity == s)} {s}"
            for s in SEVERITIES
            if any(f.severity == s for f in rows)
        )
        filt = "" if self.severity == "all" else f"  filter: {self.severity} or worse"
        self.query_one("#findings-summary", Static).update(
            Text(
                f"{len(rows)} of {len(self.report.findings)} findings  {groups or 'none'}{filt}",
                style="dim",
            )
        )

    def on_input_changed(self, event: Input.Changed) -> None:
        self.refresh_data()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.query_one(DataTable).focus()

    def action_clear_search(self) -> None:
        self.query_one("#findings-search", Input).value = ""
        self.query_one(DataTable).focus()

    def action_cycle_severity(self) -> None:
        order = ("all", *SEVERITIES)
        self.severity = order[(order.index(self.severity) + 1) % len(order)]

    def watch_severity(self) -> None:
        if self.is_mounted:
            self.refresh_data()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key.value:
            self.tm.open_finding(str(event.row_key.value))


# -- sensitive access -----------------------------------------------------------


class SensitivePane(Pane):
    def compose(self) -> ComposeResult:
        yield Static(id="sensitive-summary")
        yield DataTable(id="sensitive-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns(
            "principal", "resource", "sensitivity", "how"
        )
        self.refresh_data()

    def refresh_data(self) -> None:
        table = self.query_one(DataTable)
        table.clear()
        for s in self.report.sensitive:
            table.add_row(
                self.report.name_of(s.source),
                s.resource,
                Text(s.sensitivity, style="yellow"),
                "conditional" if s.conditional else "direct",
            )
        self.query_one("#sensitive-summary", Static).update(
            Text(
                f"{len(self.report.sensitive)} principals reach sensitive resources",
                style="dim",
            )
        )


# -- attack path detail (web: "Attack Scenarios") -------------------------------


class PathPane(Pane):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("left_square_bracket", "step(-1)", "Previous"),
        Binding("right_square_bracket", "step(1)", "Next"),
        Binding("i", "inspect", "Policies"),
    ]

    finding_id: reactive[str | None] = reactive(None)

    def compose(self) -> ComposeResult:
        with Horizontal():
            with VerticalScroll(id="path-detail"):
                yield Static(id="path-body")
            yield GraphCanvas(
                renderer=self.tm.renderer, color=self.tm.color, id="path-canvas"
            )

    def on_mount(self) -> None:
        # Watchers skip work until the pane is mounted, so draw explicitly here.
        if self.finding_id is None and self.report.findings:
            self.set_reactive(PathPane.finding_id, self.report.findings[0].id)
        self._show()

    def refresh_data(self) -> None:
        ids = [f.id for f in self.report.findings]
        self.finding_id = (
            self.finding_id if self.finding_id in ids else (ids[0] if ids else None)
        )
        self._show()

    def watch_finding_id(self) -> None:
        if self.is_mounted:
            self._show()

    def action_step(self, delta: int) -> None:
        ids = [f.id for f in self.report.findings]
        if not ids:
            return
        index = ids.index(self.finding_id) if self.finding_id in ids else 0
        self.finding_id = ids[(index + delta) % len(ids)]

    def action_inspect(self) -> None:
        if self.finding_id:
            self.tm.inspect_policies(self.finding_id)

    def _show(self) -> None:
        body = self.query_one("#path-body", Static)
        canvas = self.query_one("#path-canvas", GraphCanvas)
        if self.finding_id is None:
            body.update(Text("No attack paths.", style="dim"))
            canvas.set_view(None)
            return
        f = self.report.finding(self.finding_id)
        parts: list[Any] = [path_tree(self.report, f), Text("")]
        parts.append(Text(f.narrative))
        for grant, statement in self.report.statements_of(f):
            parts.append(Text(""))
            parts.append(Text(grant.key, style="bold cyan"))
            parts.append(Text("\n".join(statement_lines(statement)), style="dim"))
        body.update(Group(*parts))
        canvas.set_view(make_view(self.report, [f]))


# -- 3D graph explorer (web: "Topology Explorer") -------------------------------


class ExplorerPane(Pane):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("f", "focus_next", "Focus next"),
        Binding("escape", "close_search", "Close search", show=False),
    ]

    _cursor = -1

    def compose(self) -> ComposeResult:
        yield Input(
            placeholder="Find a node by name or ARN, then Enter  (press /)",
            id="explorer-search",
        )
        yield GraphCanvas(
            renderer=self.tm.renderer, color=self.tm.color, id="explorer-canvas"
        )
        yield Static(id="explorer-status")

    def on_mount(self) -> None:
        self.refresh_data()

    def refresh_data(self) -> None:
        canvas = self.query_one("#explorer-canvas", GraphCanvas)
        canvas.set_view(make_view(self.report))
        self._status(
            f"{len(self.report.raw['graph'].get('nodes', []))} nodes, "
            f"{len(self.report.findings)} paths highlighted.  "
            "Arrows or drag: orbit.  + and -: zoom.  f: focus next path node.  r: reset."
        )

    def _status(self, message: str) -> None:
        self.query_one("#explorer-status", Static).update(Text(message, style="dim"))

    def focus_search(self) -> bool:
        self.query_one("#explorer-search", Input).focus()
        return True

    def action_close_search(self) -> None:
        self.query_one("#explorer-canvas", GraphCanvas).focus()

    def path_nodes(self) -> list[str]:
        seen: dict[str, None] = {}
        for f in self.report.findings:
            for s in f.steps:
                seen.setdefault(s.src)
                seen.setdefault(s.dst)
        return list(seen)

    def action_focus_next(self) -> None:
        nodes = self.path_nodes()
        if not nodes:
            return
        self._cursor = (self._cursor + 1) % len(nodes)
        self.focus_key(nodes[self._cursor])

    def focus_key(self, key: str) -> bool:
        canvas = self.query_one("#explorer-canvas", GraphCanvas)
        if canvas.focus_node(key):
            self._status(f"Focused {self.report.name_of(key)}  ({key})")
            return True
        self._status(f"{self.report.name_of(key)} is not in the drawn graph.")
        return False

    def on_input_submitted(self, event: Input.Submitted) -> None:
        query = event.value.strip().lower()
        if not query:
            return
        for key, label in self.report.labels.items():
            if query in key.lower() or query in label.lower():
                self.focus_key(key)
                self.query_one("#explorer-canvas", GraphCanvas).focus()
                return
        self._status(f"No node matches {event.value!r}.")


# -- remediation ----------------------------------------------------------------


class RemediationPane(Pane):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("b", "toggle_before", "Before/after"),
        Binding("e", "export", "Export PR files"),
    ]

    after: reactive[bool] = reactive(True)

    def compose(self) -> ComposeResult:
        yield Static(id="remediation-summary")
        with Horizontal():
            yield DataTable(id="remediation-table", cursor_type="row")
            with VerticalScroll(id="remediation-diff-scroll"):
                yield Static(id="remediation-diff")

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("#", "edit", "paths after")
        self.refresh_data()

    def refresh_data(self) -> None:
        table = self.query_one(DataTable)
        table.clear()
        for i, edit in enumerate(self.report.edits, 1):
            table.add_row(
                str(i),
                f"{edit.op} {edit.sid}" + (f" ({edit.action})" if edit.action else ""),
                "" if edit.paths_after is None else str(edit.paths_after),
                key=str(i - 1),
            )
        self._summary()
        self._diff(0)

    def _summary(self) -> None:
        r = self.report
        text = Text()
        if self.after:
            text.append("AFTER ", style="bold green")
            text.append(
                f"{r.final_paths} attack paths remain once all {len(r.edits)} edits apply "
            )
            text.append(
                f"(was {r.initial_paths}, {r.reduction_pct:.0f}% fewer)", style="dim"
            )
        else:
            text.append("BEFORE ", style="bold red")
            text.append(f"{r.initial_paths} attack paths today: ")
            text.append(", ".join(f.id for f in r.findings[:6]) or "none", style="dim")
        text.append("   b: before/after   e: export PR files", style="dim")
        self.query_one("#remediation-summary", Static).update(text)

    def watch_after(self) -> None:
        if self.is_mounted:
            self._summary()

    def action_toggle_before(self) -> None:
        self.after = not self.after

    def _diff(self, index: int) -> None:
        target = self.query_one("#remediation-diff", Static)
        if not self.report.edits:
            target.update(
                Text("No remediation needed: there are no attack paths.", style="dim")
            )
            return
        edit = self.report.edits[min(index, len(self.report.edits) - 1)]
        text = Text()
        text.append(edit.description + "\n", style="bold")
        if edit.rationale:
            text.append(edit.rationale + "\n\n", style="dim")
        for line in edit_diff(edit):
            style = (
                "red" if line.startswith("-") else "green" if line.startswith("+") else ""
            )
            text.append(line + "\n", style=style)
        target.update(text)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is not None:
            self._diff(int(str(event.row_key.value)))

    def action_export(self) -> None:
        paths = export_remediation(self.report, self.tm.export_dir)
        self.app.notify(
            f"Wrote {', '.join(str(p) for p in paths)}", title="Remediation exported"
        )


def export_remediation(report: ReportView, directory: Path) -> list[Path]:
    """Write the PR artifacts a reviewer needs: the edits and a PR description."""

    directory.mkdir(parents=True, exist_ok=True)
    edits = report.raw.get("remediation", {}).get("edits", [])
    patch = directory / "trustmesh-remediation.json"
    patch.write_text(json.dumps(edits, indent=2) + "\n", encoding="utf-8")
    lines = [
        f"# TrustMesh remediation for {report.name}",
        "",
        f"Removes {report.initial_paths - report.final_paths} of {report.initial_paths} "
        f"privilege-escalation paths ({report.reduction_pct:.0f}%) with {len(report.edits)} "
        "policy edits.",
        "",
    ]
    for i, edit in enumerate(report.edits, 1):
        lines += [f"## {i}. {edit.description}", ""]
        if edit.rationale:
            lines += [edit.rationale, ""]
        lines += ["```diff", *edit_diff(edit), "```", ""]
    body = directory / "PR.md"
    body.write_text("\n".join(lines), encoding="utf-8")
    return [patch, body]


# -- timeline -------------------------------------------------------------------


BARS = " .:-=+*#%@"


class TimelinePane(Pane, can_focus=True):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("left", "scrub(-1)", "Earlier"),
        Binding("right", "scrub(1)", "Later"),
        Binding("home", "jump(0)", "First", show=False),
        Binding("end", "jump(-1)", "Last", show=False),
    ]

    index: reactive[int] = reactive(-1)

    def compose(self) -> ComposeResult:
        yield Static(id="timeline-body")

    def on_mount(self) -> None:
        self.refresh_data()

    def refresh_data(self) -> None:
        self.index = len(self.tm.timeline) - 1
        self._show()

    def watch_index(self) -> None:
        if self.is_mounted:
            self._show()

    def action_scrub(self, delta: int) -> None:
        if self.tm.timeline:
            self.index = max(0, min(len(self.tm.timeline) - 1, self.index + delta))

    def action_jump(self, where: int) -> None:
        if self.tm.timeline:
            self.index = where % len(self.tm.timeline)

    def _show(self) -> None:
        body = self.query_one("#timeline-body", Static)
        points = self.tm.timeline
        if not points:
            body.update(Text("No timeline for this environment.", style="dim"))
            return
        peak = max(int(p.get("escalation_paths", 0)) for p in points) or 1
        text = Text()
        text.append("Attack-surface timeline   left/right: scrub\n\n", style="bold")
        height = 8
        for level in range(height, 0, -1):
            for i, p in enumerate(points):
                value = int(p.get("escalation_paths", 0)) / peak * height
                char = "#" if value >= level else ("." if value >= level - 0.5 else " ")
                style = (
                    "bold reverse" if i == self.index else ("red" if char != " " else "")
                )
                text.append(f" {char * 3} ", style=style)
            text.append("\n")
        for i, p in enumerate(points):
            text.append(
                f" {str(p.get('captured_at', ''))[5:10]:>3} ",
                style="bold" if i == self.index else "dim",
            )
        text.append("\n\n")
        point = points[self.index]
        counts = point.get("severity_counts", {})
        text.append(f"{str(point.get('captured_at', ''))[:10]}  ", style="bold")
        text.append(f"{point.get('escalation_paths', 0)} attack paths  ")
        text.append(f"+{point.get('added', 0)} new  ", style="red")
        text.append(f"-{point.get('removed', 0)} fixed\n", style="green")
        text.append(", ".join(f"{counts.get(s, 0)} {s}" for s in SEVERITIES), style="dim")
        body.update(text)


# -- policy inspector -----------------------------------------------------------


class PoliciesPane(Pane):
    def compose(self) -> ComposeResult:
        yield Input(
            placeholder="Filter statements by policy, Sid, action, or finding id  (press /)",
            id="policies-search",
        )
        with Horizontal():
            yield DataTable(id="policies-table", cursor_type="row")
            with VerticalScroll():
                yield Static(id="policies-detail")

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("statement", "effect", "used by")
        self.refresh_data()

    def focus_search(self) -> bool:
        self.query_one("#policies-search", Input).focus()
        return True

    def users(self) -> dict[str, list[str]]:
        used: dict[str, list[str]] = {}
        for f in self.report.findings:
            for grant, _ in self.report.statements_of(f):
                used.setdefault(grant.key, []).append(f.id)
        return used

    def matching(self) -> list[str]:
        query = self.query_one("#policies-search", Input).value.strip().lower()
        used = self.users()
        keys = sorted(self.report.statements, key=lambda k: (-len(used.get(k, [])), k))
        if not query:
            return keys
        out = []
        for key in keys:
            statement = self.report.statements[key]
            haystack = " ".join(
                [key, *statement.get("actions", []), *used.get(key, [])]
            ).lower()
            if query in haystack:
                out.append(key)
        return out

    def refresh_data(self) -> None:
        table = self.query_one(DataTable)
        table.clear()
        used = self.users()
        keys = self.matching()
        for key in keys:
            statement = self.report.statements[key]
            table.add_row(
                key.split("/")[-1] if "/" in key else key,
                Text(
                    str(statement.get("effect", "")),
                    style="red" if statement.get("effect") == "Allow" else "green",
                ),
                str(len(used.get(key, []))),
                key=key,
            )
        self._detail(keys[0] if keys else None)

    def _detail(self, key: str | None) -> None:
        target = self.query_one("#policies-detail", Static)
        if key is None:
            target.update(Text("No statements match.", style="dim"))
            return
        text = Text()
        text.append(key + "\n\n", style="bold cyan")
        text.append("\n".join(statement_lines(self.report.statements.get(key))) + "\n\n")
        users = self.users().get(key, [])
        text.append(
            f"Grants a step in {len(users)} attack path{'s' if len(users) != 1 else ''}\n",
            style="bold",
        )
        for fid in users:
            f = self.report.finding(fid)
            text.append(f"  {fid} ", style="dim")
            text.append(
                f"{self.report.name_of(f.source)} -> {self.report.name_of(f.target)}\n"
            )
        target.update(text)

    def show_finding(self, finding_id: str) -> None:
        self.query_one("#policies-search", Input).value = finding_id
        self.refresh_data()

    def on_input_changed(self, event: Input.Changed) -> None:
        self.refresh_data()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is not None:
            self._detail(str(event.row_key.value))


# -- reach queries --------------------------------------------------------------


class QueryPane(Pane):
    """Who can reach a node, or what a principal can reach."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("t", "toggle_direction", "Who/what"),
    ]

    direction: reactive[str] = reactive("who-can-reach")

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._hits: list[dict[str, Any]] = []

    def compose(self) -> ComposeResult:
        yield Static(id="query-mode")
        yield Input(
            placeholder="A name or ARN, then Enter  (press /; t switches who-can-reach / what-can)",
            id="query-input",
        )
        yield Static(id="query-summary")
        with Horizontal():
            yield DataTable(id="query-table", cursor_type="row")
            with VerticalScroll():
                yield Static(id="query-detail")

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("node", "kind", "hops", "note")
        self._mode()
        self.query_one("#query-summary", Static).update(
            Text("Try: admin, acme-data-lake, or alice.", style="dim")
        )

    def focus_search(self) -> bool:
        self.query_one("#query-input", Input).focus()
        return True

    def _mode(self) -> None:
        text = Text()
        for mode in ("who-can-reach", "what-can"):
            text.append(
                f" {mode} ", style="bold reverse" if mode == self.direction else "dim"
            )
            text.append(" ")
        self.query_one("#query-mode", Static).update(text)

    def watch_direction(self) -> None:
        if self.is_mounted:
            self._mode()
            value = self.query_one("#query-input", Input).value
            if value.strip():
                self.run_query(value)

    def action_toggle_direction(self) -> None:
        self.direction = (
            "what-can" if self.direction == "who-can-reach" else "who-can-reach"
        )

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.value.strip():
            self.run_query(event.value)
            self.query_one(DataTable).focus()

    def run_query(self, node: str) -> None:
        from trustmesh.tui.source import SourceError

        table = self.query_one(DataTable)
        table.clear()
        summary = self.query_one("#query-summary", Static)
        try:
            data = self.tm.source.query(self.direction, node.strip())
        except SourceError as exc:
            self._hits = []
            summary.update(Text(str(exc), style="red"))
            self.query_one("#query-detail", Static).update("")
            return
        self._hits = list(data.get("hits", []))
        who = data.get("subject_label", node)
        if self.direction == "who-can-reach":
            head = f"{len(self._hits)} principal(s) can reach {who}"
        else:
            head = f"{who} can reach {len(self._hits)} node(s)"
            if data.get("admin"):
                head += "; it can become admin-equivalent"
        summary.update(Text(head, style="bold"))
        for i, hit in enumerate(self._hits):
            notes = [
                n
                for n in (
                    "admin" if hit.get("admin") else "",
                    hit.get("sensitivity", "none")
                    if hit.get("sensitivity", "none") != "none"
                    else "",
                    "conditional" if hit.get("conditional") else "",
                )
                if n
            ]
            table.add_row(
                str(hit.get("label", "")),
                str(hit.get("kind", "")),
                str(hit.get("hops", 0)),
                Text(", ".join(notes), style="yellow"),
                key=str(i),
            )
        self._detail(0)

    def _detail(self, index: int) -> None:
        target = self.query_one("#query-detail", Static)
        if not self._hits:
            target.update(Text("Nothing.", style="dim"))
            return
        hit = self._hits[min(index, len(self._hits) - 1)]
        text = Text()
        text.append(f"{hit.get('node_id', '')}\n\n", style="bold cyan")
        via = hit.get("via", [])
        if not via:
            text.append(
                "Admin-equivalent: reaches everything.\n"
                if hit.get("admin")
                else "Direct.\n",
                style="dim",
            )
        for i, step in enumerate(via, 1):
            text.append(f"{i}. ", style="bold")
            text.append(str(step.get("verb", "")).removeprefix("can-"), style="bold")
            text.append(f" {step.get('dst_label', step.get('dst', ''))}  ")
            text.append(f"{step.get('action', '')}\n", style="yellow")
            for grant in step.get("granted_by", []):
                text.append(f"   granted by {grant}\n", style="dim")
        target.update(text)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is not None:
            self._detail(int(str(event.row_key.value)))


# -- compliance -----------------------------------------------------------------


class CompliancePane(Pane):
    """Findings related to each control of CIS AWS 3.0 and NIST 800-53 r5."""

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("t", "next_framework", "Framework"),
    ]

    framework_index: reactive[int] = reactive(0)

    def compose(self) -> ComposeResult:
        yield Static(id="compliance-mode")
        yield Static(id="compliance-summary")
        with Horizontal():
            yield DataTable(id="compliance-table", cursor_type="row", zebra_stripes=True)
            with VerticalScroll():
                yield Static(id="compliance-detail")

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns("control", "status", "open", "worst")
        self.refresh_data()

    def results(self) -> list[dict[str, Any]]:
        # Mapped from the findings shown, so it always agrees with them (a
        # payload's own ``compliance`` section could be from another version).
        from trustmesh.compliance import assess_all

        return assess_all(self.report.raw)

    def current(self) -> dict[str, Any]:
        results = self.results()
        return results[self.framework_index % len(results)]

    def action_next_framework(self) -> None:
        self.framework_index = (self.framework_index + 1) % len(self.results())

    def watch_framework_index(self) -> None:
        if self.is_mounted:
            self.refresh_data()

    def refresh_data(self) -> None:
        results = self.results()
        result = self.current()
        mode = Text()
        for i, item in enumerate(results):
            active = i == self.framework_index % len(results)
            mode.append(f" {item['title']} ", style="bold reverse" if active else "dim")
            mode.append(" ")
        mode.append("  t switches", style="dim")
        self.query_one("#compliance-mode", Static).update(mode)
        self.query_one("#compliance-summary", Static).update(
            Text(
                f"{result['controls_with_findings']} of {len(result['results'])} controls have "
                f"related findings; {result['findings_in_scope']} finding(s) in scope. "
                "None found means no related escalation path, not that a control is met.",
                style="dim",
            )
        )
        table = self.query_one(DataTable)
        table.clear()
        for control in result["results"]:
            table.add_row(
                control["id"],
                Text("findings", style="red")
                if control["status"] == "findings"
                else Text("none found", style="green"),
                str(control["open"]),
                _severity(control["max_severity"]) if control["max_severity"] else "-",
                key=control["id"],
            )
        self._detail(result["results"][0]["id"] if result["results"] else None)

    def _detail(self, control_id: str | None) -> None:
        target = self.query_one("#compliance-detail", Static)
        result = self.current()
        control = next((c for c in result["results"] if c["id"] == control_id), None)
        if control is None:
            target.update(Text("No controls.", style="dim"))
            return
        text = Text()
        text.append(f"{result['title']} {control['id']}\n", style="bold cyan")
        text.append(control["title"] + "\n\n")
        if not control["finding_ids"]:
            text.append("No related findings.\n", style="green")
        known = {f.id for f in self.report.findings}
        for finding_id in control["finding_ids"]:
            if finding_id not in known:
                continue
            finding = self.report.finding(finding_id)
            text.append(f"  {finding_id} ", style="dim")
            text.append_text(_severity(finding.severity))
            text.append(
                f" {self.report.name_of(finding.source)} -> {self.report.name_of(finding.target)}"
                + ("  (suppressed)" if finding.suppressed else "")
                + "\n"
            )
        text.append(f"\nSource: {result['source']}\n", style="dim")
        target.update(text)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is not None:
            self._detail(str(event.row_key.value))
