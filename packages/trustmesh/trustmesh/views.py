"""View models over the report payload, shared by the CLI views and the TUI.

Everything here reads the dict :func:`trustmesh.reporting.build_report` returns,
which is also what ``GET /environments/{id}/report`` serves. So ``trustmesh
dashboard``, ``trustmesh paths``, and the TUI show the same thing whether the data
came from a local file or from a running API, and nothing here imports a UI
library.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")

VERB_LABELS = {
    "can-assume": "assume",
    "can-run-as": "run as",
    "can-pass-role": "pass role",
    "can-create-credential": "mint credential",
    "can-modify-policy-of": "rewrite policy",
    "can-attach-policy-to": "attach policy",
    "can-access": "access",
    "member-of": "member of",
}

_ARN_TAIL = re.compile(r"[:/]")


def short_name(node_id: str, labels: dict[str, str] | None = None) -> str:
    """A readable name: the graph label, else the last part of the ARN."""

    if labels and node_id in labels and labels[node_id]:
        return labels[node_id]
    if node_id.endswith(":root"):
        account = node_id.split(":")[4] if node_id.count(":") >= 4 else node_id
        return f"account {account} (root)"
    parts = [p for p in _ARN_TAIL.split(node_id) if p]
    return parts[-1] if parts else node_id


@dataclass(frozen=True)
class Grant:
    policy_id: str
    sid: str
    kind: str

    @property
    def key(self) -> str:
        return f"{self.policy_id}#{self.sid}"


@dataclass(frozen=True)
class Step:
    src: str
    dst: str
    verb: str
    action: str
    conditional: bool
    grants: tuple[Grant, ...]
    conditions: tuple[str, ...] = ()

    @property
    def verb_label(self) -> str:
        return VERB_LABELS.get(self.verb, self.verb)


@dataclass(frozen=True)
class Finding:
    id: str
    severity: str
    risk: float
    confidence: float
    source: str
    target: str
    kind: str
    techniques: tuple[str, ...]
    steps: tuple[Step, ...]
    narrative: str
    preconditions: tuple[str, ...] = ()
    fingerprint: str = ""
    # The accepting suppression (rule, owner, justification, expires), if any.
    suppressed: dict[str, Any] | None = None

    @property
    def conditional(self) -> bool:
        return any(step.conditional for step in self.steps)


@dataclass(frozen=True)
class SensitiveRow:
    source: str
    resource: str
    sensitivity: str
    conditional: bool


@dataclass(frozen=True)
class RemediationEdit:
    op: str
    policy_id: str
    sid: str
    action: str | None
    description: str
    rationale: str
    paths_after: int | None
    before: dict[str, Any] | None
    after: dict[str, Any] | None


@dataclass
class ReportView:
    """The report, indexed for display."""

    raw: dict[str, Any]
    environment_id: str
    name: str
    labels: dict[str, str]
    node_kinds: dict[str, dict[str, Any]]
    findings: list[Finding]
    sensitive: list[SensitiveRow]
    severity_counts: dict[str, int]
    statements: dict[str, dict[str, Any]]
    initial_paths: int
    final_paths: int
    reduction_pct: float
    edits: list[RemediationEdit] = field(default_factory=list)

    @property
    def suppressed_count(self) -> int:
        return sum(1 for f in self.findings if f.suppressed)

    def name_of(self, node_id: str) -> str:
        return short_name(node_id, self.labels)

    def finding(self, finding_id: str) -> Finding:
        for item in self.findings:
            if item.id == finding_id:
                return item
        raise KeyError(finding_id)

    def search(self, query: str) -> list[Finding]:
        """Findings whose id, severity, names, techniques, or ARNs contain ``query``."""

        q = query.strip().lower()
        if not q:
            return list(self.findings)
        out = []
        for item in self.findings:
            haystack = " ".join(
                [
                    item.id,
                    item.severity,
                    item.kind,
                    item.source,
                    item.target,
                    self.name_of(item.source),
                    self.name_of(item.target),
                    *item.techniques,
                    *(step.verb_label for step in item.steps),
                ]
            ).lower()
            if q in haystack:
                out.append(item)
        return out

    def statements_of(
        self, finding: Finding
    ) -> list[tuple[Grant, dict[str, Any] | None]]:
        """Every policy statement that grants a step of ``finding``, once each."""

        seen: dict[str, tuple[Grant, dict[str, Any] | None]] = {}
        for step in finding.steps:
            for grant in step.grants:
                seen.setdefault(grant.key, (grant, self.statements.get(grant.key)))
        return list(seen.values())


def _edge_index(graph: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    index: dict[tuple[str, str, str], dict[str, Any]] = {}
    for edge in graph.get("edges", []):
        attrs = edge.get("attributes", {})
        index.setdefault((edge["source"], edge["target"], attrs.get("verb", "")), attrs)
    return index


def _steps(
    signature: list[str], edges: dict[tuple[str, str, str], dict[str, Any]]
) -> tuple[Step, ...]:
    steps = []
    for part in signature:
        src, verb, dst, action = [*part.split("|"), "", "", ""][:4]
        attrs = edges.get((src, dst, verb), {})
        grants = tuple(
            Grant(
                str(g.get("policy_id", "")), str(g.get("sid", "")), str(g.get("kind", ""))
            )
            for g in attrs.get("granted_by", [])
        )
        steps.append(
            Step(
                src=src,
                dst=dst,
                verb=verb,
                action=action or str(attrs.get("action", "")),
                conditional=attrs.get("confidence") == "conditional",
                grants=grants,
                conditions=tuple(str(c) for c in attrs.get("gating_conditions", [])),
            )
        )
    return tuple(steps)


def _after(
    op: str, action: str | None, before: dict[str, Any] | None
) -> dict[str, Any] | None:
    if before is None or op == "remove-statement":
        return None
    after = dict(before)
    if op == "remove-action" and action:
        after["actions"] = [a for a in before.get("actions", []) if a != action]
    return after


def build_view(report: dict[str, Any]) -> ReportView:
    graph = report.get("graph", {"nodes": [], "edges": []})
    labels = {
        n["key"]: str(n.get("attributes", {}).get("label", ""))
        for n in graph.get("nodes", [])
    }
    node_kinds = {n["key"]: dict(n.get("attributes", {})) for n in graph.get("nodes", [])}
    edges = _edge_index(graph)
    statements: dict[str, dict[str, Any]] = dict(report.get("statements", {}))

    findings = [
        Finding(
            id=str(f["id"]),
            severity=str(f.get("severity", "low")),
            risk=float(f.get("risk_score", 0.0)),
            confidence=float(f.get("confidence", 1.0)),
            source=str(f.get("source_id", "")),
            target=str(f.get("target_id", "")),
            kind=str(f.get("kind", "")),
            techniques=tuple(f.get("technique_ids", [])),
            steps=_steps(list(f.get("signature", [])), edges),
            narrative=str(f.get("narrative", "")),
            preconditions=tuple(str(p) for p in f.get("preconditions", [])),
            fingerprint=str(f.get("fingerprint", "")),
            suppressed=f.get("suppressed"),
        )
        for f in report.get("findings", [])
    ]
    findings.sort(
        key=lambda f: (
            -f.risk,
            SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 9,
            f.id,
        )
    )

    remediation = report.get("remediation", {}) or {}
    steps = remediation.get("steps", [])
    edits = []
    for i, edit in enumerate(remediation.get("edits", [])):
        key = f"{edit.get('policy_id', '')}#{edit.get('sid', '')}"
        before = statements.get(key)
        step = steps[i] if i < len(steps) else {}
        edits.append(
            RemediationEdit(
                op=str(edit.get("op", "")),
                policy_id=str(edit.get("policy_id", "")),
                sid=str(edit.get("sid", "")),
                action=edit.get("action"),
                description=str(step.get("edit", edit.get("op", ""))),
                rationale=str(step.get("rationale", "")),
                paths_after=step.get("paths_after"),
                before=before,
                after=_after(str(edit.get("op", "")), edit.get("action"), before),
            )
        )

    counts = {
        level: int(report.get("severity_counts", {}).get(level, 0))
        for level in SEVERITIES
    }
    return ReportView(
        raw=report,
        environment_id=str(report.get("environment_id", "")),
        name=str(report.get("name") or report.get("environment_id", "")),
        labels=labels,
        node_kinds=node_kinds,
        findings=findings,
        sensitive=[
            SensitiveRow(
                source=str(s.get("source_id", "")),
                resource=str(s.get("resource_arn", "")),
                sensitivity=str(s.get("sensitivity", "")),
                conditional=bool(s.get("conditional", False)),
            )
            for s in report.get("sensitive_access", [])
        ],
        severity_counts=counts,
        statements=statements,
        initial_paths=int(remediation.get("initial_paths", len(findings))),
        final_paths=int(remediation.get("final_paths", len(findings))),
        reduction_pct=float(remediation.get("reduction_pct", 0.0)),
        edits=edits,
    )


def statement_lines(statement: dict[str, Any] | None) -> list[str]:
    """A policy statement as short, aligned text lines."""

    if statement is None:
        return ["(statement not in the report)"]
    lines = [
        f"Sid       {statement.get('sid', '')}",
        f"Effect    {statement.get('effect', '')}",
    ]
    for key, label in (
        ("principals", "Principal"),
        ("actions", "Action"),
        ("not_actions", "NotAction"),
        ("resources", "Resource"),
    ):
        # The label repeats on every value so each line stands alone in a diff.
        lines.extend(f"{label:<9} {value}" for value in statement.get(key) or [])
    conditions = statement.get("conditions") or statement.get("condition")
    if conditions:
        lines.append(f"Condition {conditions}")
    return lines


def edit_diff(edit: RemediationEdit) -> list[str]:
    """A unified-diff-style view of one remediation edit, from report data alone."""

    head = [f"--- {edit.policy_id}#{edit.sid}", "+++ after remediation"]
    before = statement_lines(edit.before)
    if edit.after is None:
        return head + [f"-{line}" for line in before]
    after = statement_lines(edit.after)
    out = list(head)
    matcher = difflib.SequenceMatcher(a=before, b=after, autojunk=False)
    for op, a0, a1, b0, b1 in matcher.get_opcodes():
        if op == "equal":
            out += [f" {line}" for line in before[a0:a1]]
            continue
        out += [f"-{line}" for line in before[a0:a1]]
        out += [f"+{line}" for line in after[b0:b1]]
    return out


# --- 2D layered layout for logs ---------------------------------------------------


def layered_paths(
    view: ReportView, findings: list[Finding] | None = None, width: int = 100
) -> str:
    """Attack paths as a plain-ASCII layered diagram: one row per path, one column
    per step, with columns aligned across rows so shared stages line up.

    ::

        [critical 100] tm-3cbebcdd71
          ci-deployer --assume--> admin
    """

    chosen = view.findings if findings is None else findings
    if not chosen:
        return "No attack paths."
    depth = max(len(f.steps) for f in chosen) + 1
    cells: list[list[str]] = []
    arrows: list[list[str]] = []
    for f in chosen:
        names = [view.name_of(f.steps[0].src if f.steps else f.source)]
        names += [view.name_of(s.dst) for s in f.steps]
        verbs = [
            f"-{s.verb_label.replace(' ', '-')}{'?' if s.conditional else ''}-"
            for s in f.steps
        ]
        cells.append(names + [""] * (depth - len(names)))
        arrows.append(verbs + [""] * (depth - 1 - len(verbs)))
    name_w = [max(len(row[i]) for row in cells) for i in range(depth)]
    # Arrows are padded with dashes before the head, so the "+2" adds "> ".
    arrow_w = [max(len(row[i]) for row in arrows) + 1 for i in range(depth - 1)]
    lines = []
    header = ""
    for i in range(depth):
        header += f"{('step ' + str(i)) if i else 'start':<{name_w[i]}}"
        if i < depth - 1:
            header += " " * (arrow_w[i] + 2)
    lines.append("  " + header.rstrip())
    for f, names, verbs in zip(chosen, cells, arrows, strict=True):
        flag = " (conditional)" if f.conditional else ""
        lines.append(f"[{f.severity} {f.risk:.0f}] {f.id} {f.kind}{flag}")
        row = ""
        for i in range(depth):
            row += f"{names[i]:<{name_w[i]}}"
            if i < depth - 1:
                arrow = verbs[i]
                row += (
                    f" {arrow:-<{arrow_w[i] - 1}}> " if arrow else " " * (arrow_w[i] + 2)
                )
        lines.append("  " + row.rstrip())
    lines.append("")
    lines.append("Edges ending in '?' are conditional: a policy condition must hold.")
    cut = [line if len(line) <= width else line[: width - 3] + "..." for line in lines]
    return "\n".join(line.encode("ascii", "replace").decode("ascii") for line in cut)


# --- serializable summaries --------------------------------------------------------


def dashboard_data(view: ReportView, top: int = 5) -> dict[str, Any]:
    return {
        "environment_id": view.environment_id,
        "name": view.name,
        "severity_counts": view.severity_counts,
        "findings": len(view.findings),
        "suppressed": view.suppressed_count,
        "top_paths": [finding_data(view, f) for f in view.findings[:top]],
        "sensitive_access": [
            {
                "source": view.name_of(s.source),
                "source_id": s.source,
                "resource_arn": s.resource,
                "sensitivity": s.sensitivity,
                "conditional": s.conditional,
            }
            for s in view.sensitive
        ],
        "remediation": {
            "before": view.initial_paths,
            "after": view.final_paths,
            "reduction_pct": view.reduction_pct,
            "edits": [e.description for e in view.edits],
        },
    }


def finding_data(view: ReportView, f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "fingerprint": f.fingerprint,
        "suppressed": f.suppressed,
        "severity": f.severity,
        "risk_score": f.risk,
        "confidence": f.confidence,
        "kind": f.kind,
        "source": view.name_of(f.source),
        "source_id": f.source,
        "target": view.name_of(f.target),
        "target_id": f.target,
        "techniques": list(f.techniques),
        "conditional": f.conditional,
        "steps": [
            {
                "from": view.name_of(s.src),
                "to": view.name_of(s.dst),
                "verb": s.verb,
                "action": s.action,
                "conditional": s.conditional,
                "granted_by": [g.key for g in s.grants],
            }
            for s in f.steps
        ],
    }


def dashboard_markdown(view: ReportView, top: int = 5) -> str:
    c = view.severity_counts
    out = [
        f"# TrustMesh: {view.name}",
        "",
        f"**{len(view.findings)} attack paths**: "
        + ", ".join(f"{c[s]} {s}" for s in SEVERITIES),
        "",
        "## Top paths",
        "",
        "| Risk | Severity | Finding | From | To | Techniques |",
        "|---:|---|---|---|---|---|",
    ]
    for f in view.findings[:top]:
        out.append(
            f"| {f.risk:.0f} | {f.severity} | `{f.id}` | {view.name_of(f.source)} | "
            f"{view.name_of(f.target)} | {', '.join(f.techniques)} |"
        )
    out += ["", "## Sensitive access", ""]
    if view.sensitive:
        out += ["| Principal | Resource | Sensitivity |", "|---|---|---|"]
        out += [
            f"| {view.name_of(s.source)} | `{s.resource}` | {s.sensitivity} |"
            for s in view.sensitive
        ]
    else:
        out.append("None.")
    out += [
        "",
        "## Remediation",
        "",
        f"{view.initial_paths} paths before, {view.final_paths} after "
        f"({view.reduction_pct:.0f}% fewer) with {len(view.edits)} edits:",
        "",
    ]
    out += [f"1. {e.description}" for e in view.edits]
    return "\n".join(out) + "\n"


def paths_markdown(view: ReportView, findings: list[Finding]) -> str:
    out = [f"# Attack paths in {view.name}", ""]
    for f in findings:
        out += [f"## {f.severity.upper()} {f.risk:.0f}: `{f.id}`", ""]
        out.append(
            f"{view.name_of(f.source)} reaches {view.name_of(f.target)} ({f.kind})."
        )
        out.append("")
        for i, s in enumerate(f.steps, 1):
            grants = ", ".join(f"`{g.key}`" for g in s.grants) or "unknown"
            cond = " (conditional)" if s.conditional else ""
            out.append(
                f"{i}. **{view.name_of(s.src)}** {s.verb_label} **{view.name_of(s.dst)}** "
                f"via `{s.action}`{cond}, granted by {grants}"
            )
        out.append("")
    return "\n".join(out)
