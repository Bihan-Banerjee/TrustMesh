"""Optional LLM-assisted stakeholder report, grounded on the deterministic facts.

This layer never invents findings. It takes only the facts TrustMesh already
computed (the deterministic per-path narratives, severities, techniques, and the
measured remediation) and asks a constrained model to rephrase them into a
plain-language executive summary for non-technical readers. The model is told, in
the strongest terms, to add nothing that is not in the input.

It is opt-in. The default path is a fully deterministic template that requires no
network and no API key, so the feature always works offline; the LLM only
improves the prose when explicitly enabled and available. Uses the official
Anthropic SDK; the model id is ``claude-opus-5`` by default and can be overridden
with the ``TRUSTMESH_LLM_MODEL`` environment variable.
"""

from __future__ import annotations

import os
from typing import Any

DEFAULT_MODEL = os.environ.get("TRUSTMESH_LLM_MODEL", "claude-opus-5")

_SYSTEM_PROMPT = (
    "You are a security writer preparing an executive summary for non-technical "
    "stakeholders. You will be given a set of already-verified findings from an "
    "IAM privilege-escalation analysis. Rephrase ONLY those findings into clear, "
    "plain language. Do not invent, infer, or add any fact, number, name, "
    "technique, or recommendation that is not present in the input. If the input "
    "does not state something, do not claim it. Keep it concise and factual."
)


def build_grounded_facts(report: dict[str, Any]) -> str:
    """Assemble the strictly factual context the LLM is allowed to use."""

    lines: list[str] = [f"Environment: {report.get('environment_id', 'unknown')}"]
    counts = report.get("severity_counts", {})
    if counts:
        summary = ", ".join(f"{k}: {v}" for k, v in counts.items() if v)
        lines.append(f"Findings by severity: {summary or 'none'}")

    lines.append("")
    lines.append("Findings:")
    for finding in report.get("findings", []):
        lines.append(
            f"- [{finding['severity']}] risk {finding['risk_score']}, "
            f"confidence {finding['confidence']}, techniques "
            f"{', '.join(finding['technique_ids']) or 'none'}: {finding['narrative']}"
        )

    rem = report.get("remediation")
    if rem:
        lines.append("")
        lines.append(
            f"Remediation: escalation paths reduced from {rem['initial_paths']} to "
            f"{rem['final_paths']} ({rem['reduction_pct']} percent) with "
            f"{len(rem.get('steps', []))} targeted policy edits."
        )
    return "\n".join(lines)


def generate_stakeholder_report(
    report: dict[str, Any], *, use_llm: bool = False, model: str | None = None
) -> str:
    """Return a plain-language stakeholder summary in Markdown.

    With ``use_llm=False`` (default) this is a deterministic template. With
    ``use_llm=True`` it calls Claude to rephrase the same grounded facts, falling
    back to the template if the SDK or credentials are unavailable.
    """

    grounded = build_grounded_facts(report)
    if not use_llm:
        return _template_report(report, grounded)
    return _llm_report(report, grounded, model or DEFAULT_MODEL)


def _template_report(report: dict[str, Any], grounded: str) -> str:
    findings = report.get("findings", [])
    rem = report.get("remediation", {})
    critical = sum(1 for f in findings if f["severity"] == "critical")
    lines = [
        f"# Privilege-escalation summary: {report.get('environment_id', 'environment')}",
        "",
        f"TrustMesh found {len(findings)} privilege-escalation "
        f"{'path' if len(findings) == 1 else 'paths'}"
        + (f", of which {critical} are critical." if critical else "."),
        "",
        "## What this means",
        "",
        "Each path below is a chain of permissions that lets a lower-privilege "
        "identity gain administrative control. Every step is backed by a specific "
        "policy statement.",
        "",
        "## Findings",
        "",
    ]
    for finding in findings:
        lines.append(
            f"- **{finding['severity'].upper()}** ({finding['risk_score']}): {finding['narrative']}"
        )
    if rem:
        lines += [
            "",
            "## Remediation",
            "",
            f"Applying {len(rem.get('steps', []))} targeted policy changes reduces "
            f"escalation paths from {rem.get('initial_paths', 0)} to "
            f"{rem.get('final_paths', 0)} ({rem.get('reduction_pct', 0)} percent).",
        ]
    return "\n".join(lines)


def _llm_report(report: dict[str, Any], grounded: str, model: str) -> str:
    try:
        import anthropic
    except ImportError:
        return (
            _template_report(report, grounded)
            + "\n\n<!-- anthropic SDK not installed; used template -->"
        )

    try:
        client = anthropic.Anthropic()
        response = client.messages.create(
            model=model,
            # Opus 5 thinks by default and thinking counts toward max_tokens, so a
            # small cap could cut the summary off mid-sentence.
            max_tokens=16000,
            system=_SYSTEM_PROMPT,
            messages=[
                {
                    "role": "user",
                    "content": (
                        "Write the executive summary using only these facts:\n\n"
                        + grounded
                    ),
                }
            ],
        )
    except Exception:  # any SDK, credential, or network error falls back to template
        return (
            _template_report(report, grounded)
            + "\n\n<!-- LLM unavailable; used template -->"
        )

    if response.stop_reason == "refusal":
        return (
            _template_report(report, grounded) + "\n\n<!-- LLM refused; used template -->"
        )

    if response.stop_reason == "max_tokens":
        return (
            _template_report(report, grounded)
            + "\n\n<!-- LLM output was truncated; used template -->"
        )
    text = "".join(block.text for block in response.content if block.type == "text")
    return text.strip() or _template_report(report, grounded)
