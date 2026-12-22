"""Package a remediation plan as the files of a pull request."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from trustmesh.ir.models import Environment
from trustmesh.remediate import build_pr_artifacts, build_pr_body
from trustmesh.remediate.model import PolicyEdit, RemediationPlan

ARTIFACT_DIR = ".trustmesh/remediation"


@dataclass
class RemediationChange:
    files: dict[str, str]
    body: str
    in_place: list[str] = field(default_factory=list)
    unmatched: list[PolicyEdit] = field(default_factory=list)


def load_policy_map(path: Path) -> dict[str, str]:
    data = json.loads(path.read_text("utf-8"))
    if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
        raise ValueError(f"{path} must map policy ids to file paths")
    return {str(k): str(v).replace("\\", "/") for k, v in data.items()}


def remediation_change(
    env: Environment,
    plan: RemediationPlan,
    *,
    policy_map: dict[str, str] | None = None,
    root: Path | None = None,
) -> RemediationChange:
    """The files to commit and the PR body.

    The JSON patch and the diff always go under ``.trustmesh/remediation/<env>/``.
    A policy listed in ``policy_map`` whose file is in the checkout under ``root``
    is also patched in place, so merging the PR changes the real policy.
    """

    from trustmesh.github.pr import patch_policy_document

    root = root or Path.cwd()
    slug = (
        re.sub(r"[^a-z0-9-]+", "-", plan.environment_id.lower()).strip("-")
        or "environment"
    )
    artifacts = build_pr_artifacts(env, plan)
    files = {
        f"{ARTIFACT_DIR}/{slug}/remediation.json": artifacts["remediation.json"],
        f"{ARTIFACT_DIR}/{slug}/remediation.diff": artifacts["remediation.diff"],
    }
    by_policy: dict[str, list[PolicyEdit]] = defaultdict(list)
    for step in plan.steps:
        by_policy[step.edit.policy_id].append(step.edit)

    in_place: list[str] = []
    unmatched: list[PolicyEdit] = []
    for policy_id, edits in by_policy.items():
        relative = (policy_map or {}).get(policy_id)
        if relative is None:
            continue
        source = root / relative
        if not source.is_file():
            unmatched.extend(edits)
            continue
        patched, missed = patch_policy_document(source.read_text("utf-8"), edits)
        unmatched.extend(missed)
        if len(missed) < len(edits):
            files[relative] = patched
            in_place.append(relative)

    body = build_pr_body(env, plan)
    if in_place:
        body += "\n## Changed in place\n\n" + "".join(
            f"- `{p}`\n" for p in sorted(in_place)
        )
        body += "\nMerging this pull request changes these policy files.\n"
    if unmatched:
        body += "\n## Not applied in place\n\n"
        body += "".join(f"- {e.describe()}\n" for e in unmatched)
        body += "\nThe JSON patch still lists these edits; apply them by hand.\n"
    return RemediationChange(files, body, sorted(in_place), unmatched)
