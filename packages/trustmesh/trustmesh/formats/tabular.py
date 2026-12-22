"""CSV and Markdown exports of a report's findings."""

from __future__ import annotations

import csv
import io
from typing import Any

from trustmesh.formats.common import rows

CSV_COLUMNS = (
    "id",
    "fingerprint",
    "severity",
    "risk_score",
    "confidence",
    "kind",
    "length",
    "source",
    "target",
    "techniques",
    "controls",
    "suppressed",
    "narrative",
)


def _cell(value: str) -> str:
    # Spreadsheets run cells that start with these as formulas (CSV injection).
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def to_csv(report: dict[str, Any]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for row in rows(report):
        writer.writerow(
            [
                _cell(value)
                for value in (
                    row.id,
                    row.fingerprint,
                    row.severity,
                    f"{row.risk_score:g}",
                    f"{row.confidence:g}",
                    str(row.finding.get("kind", "")),
                    str(row.finding.get("length", "")),
                    row.source.uid,
                    row.target.uid,
                    ";".join(row.techniques),
                    ";".join(row.controls),
                    "yes" if row.suppressed else "no",
                    row.narrative,
                )
            ]
        )
    return out.getvalue()


def _md(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def to_markdown(report: dict[str, Any]) -> str:
    items = rows(report)
    counts = report.get("severity_counts", {})
    lines = [
        f"# TrustMesh findings: {_md(str(report.get('name') or report.get('environment_id', '')))}",
        "",
        f"{len(items)} escalation path(s): "
        + ", ".join(
            f"{counts.get(s, 0)} {s}" for s in ("critical", "high", "medium", "low")
        )
        + ".",
        "",
    ]
    if not items:
        return "\n".join([*lines, "No escalation paths found.", ""])
    lines += [
        "| id | severity | risk | source | target | techniques | status |",
        "|---|---|---:|---|---|---|---|",
    ]
    for row in items:
        lines.append(
            f"| `{row.id}` | {row.severity} | {row.risk_score:g} | {_md(row.source.label)} | "
            f"{_md(row.target.label)} | {_md(', '.join(row.techniques) or '-')} | "
            f"{'suppressed' if row.suppressed else 'open'} |"
        )
    lines.append("")
    for row in items:
        lines += [f"## {row.id}: {_md(row.title)}", "", _md(row.narrative), ""]
        if row.controls:
            lines += [
                "Related controls: " + ", ".join(f"`{c}`" for c in row.controls),
                "",
            ]
        if row.suppressed:
            lines += [
                f"Suppressed by {_md(str(row.suppressed.get('owner', '')))} until "
                f"{row.suppressed.get('expires', '')}: "
                f"{_md(str(row.suppressed.get('justification', '')))}",
                "",
            ]
    return "\n".join(lines)
