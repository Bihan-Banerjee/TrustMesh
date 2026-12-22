"""A self-contained HTML report: no scripts, no external assets, every value escaped."""

from __future__ import annotations

from html import escape
from typing import Any

from trustmesh.formats.common import now_utc, product_version, rows

_STYLE = """
:root { color-scheme: light dark; --fg: #1b1f24; --muted: #59636e; --line: #d1d9e0;
  --bg: #ffffff; --panel: #f6f8fa; --critical: #b3261e; --high: #c2410c;
  --medium: #a16207; --low: #3f6212; }
@media (prefers-color-scheme: dark) { :root { --fg: #e6edf3; --muted: #9198a1;
  --line: #3d444d; --bg: #0d1117; --panel: #151b23; --critical: #ff8a80;
  --high: #fdba74; --medium: #fde047; --low: #bef264; } }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 72rem; padding: 2rem 1.25rem; font: 15px/1.55
  system-ui, -apple-system, "Segoe UI", sans-serif; color: var(--fg); background: var(--bg); }
h1 { font-size: 1.6rem; margin: 0 0 .25rem; } h2 { font-size: 1.15rem; margin: 2rem 0 .75rem; }
.meta { color: var(--muted); margin: 0 0 1.5rem; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); gap: .75rem; }
.tile { background: var(--panel); border: 1px solid var(--line); border-radius: .5rem; padding: .75rem 1rem; }
.tile b { display: block; font-size: 1.6rem; }
table { width: 100%; border-collapse: collapse; font-size: .92rem; }
th, td { text-align: left; padding: .45rem .6rem; border-bottom: 1px solid var(--line); vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
code { font: .85em ui-monospace, SFMono-Regular, Consolas, monospace; overflow-wrap: anywhere; }
.sev { font-weight: 700; text-transform: capitalize; }
.critical { color: var(--critical); } .high { color: var(--high); }
.medium { color: var(--medium); } .low { color: var(--low); }
details { border: 1px solid var(--line); border-radius: .5rem; padding: .6rem 1rem; margin: .5rem 0; }
summary { cursor: pointer; font-weight: 600; }
.muted { color: var(--muted); }
"""


def _compliance(report: dict[str, Any]) -> str:
    from trustmesh.compliance import assess_all

    parts = []
    for result in assess_all(report):
        body = "".join(
            f"<tr><td><code>{escape(c['id'])}</code></td><td>{escape(c['title'])}</td>"
            f"<td>{'related findings' if c['status'] == 'findings' else 'none found'}</td>"
            f"<td>{c['open']}</td></tr>"
            for c in result["results"]
        )
        parts.append(
            f"<h3>{escape(result['title'])} {escape(result['version'])}</h3>"
            f'<p class="muted">{escape(result["notice"])} '
            f'<a href="{escape(result["source"])}">Source</a>.</p>'
            "<table><thead><tr><th>Control</th><th>Summary</th><th>Status</th>"
            f"<th>Open</th></tr></thead><tbody>{body}</tbody></table>"
        )
    return "".join(parts)


def to_html(report: dict[str, Any]) -> str:
    items = rows(report)
    counts = report.get("severity_counts", {})
    name = escape(str(report.get("name") or report.get("environment_id", "")))
    tiles = "".join(
        f'<div class="tile"><b class="{s}">{int(counts.get(s, 0))}</b>{s}</div>'
        for s in ("critical", "high", "medium", "low")
    )
    table = "".join(
        f"<tr><td><code>{escape(r.id)}</code></td>"
        f'<td class="sev {escape(r.severity)}">{escape(r.severity)}</td>'
        f"<td>{r.risk_score:g}</td><td>{escape(r.source.label)}</td>"
        f"<td>{escape(r.target.label)}</td>"
        f"<td>{escape(', '.join(r.techniques) or '-')}</td>"
        f"<td>{'suppressed' if r.suppressed else 'open'}</td></tr>"
        for r in items
    )
    details = "".join(
        f"<details><summary>{escape(r.id)}: {escape(r.title)}</summary>"
        f"<p>{escape(r.narrative)}</p>"
        f'<p class="muted">Fingerprint <code>{escape(r.fingerprint)}</code>'
        + (f"; controls {escape(', '.join(r.controls))}" if r.controls else "")
        + "</p></details>"
        for r in items
    )
    findings = (
        "<table><thead><tr><th>ID</th><th>Severity</th><th>Risk</th><th>Source</th>"
        f"<th>Target</th><th>Techniques</th><th>Status</th></tr></thead><tbody>{table}</tbody></table>"
        f"{details}"
        if items
        else "<p>No escalation paths found.</p>"
    )
    generated = now_utc(None).strftime("%Y-%m-%d %H:%M UTC")
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'\">"
        f"<title>TrustMesh report: {name}</title><style>{_STYLE}</style></head><body>"
        f"<h1>TrustMesh report: {name}</h1>"
        f'<p class="meta">{len(items)} escalation path(s). Generated {generated} by '
        f"TrustMesh {escape(product_version())}.</p>"
        f'<div class="tiles">{tiles}</div>'
        f"<h2>Findings</h2>{findings}"
        f"<h2>Compliance mapping</h2>{_compliance(report)}"
        "</body></html>\n"
    )
