"""Load and save TrustMesh environments as IR-shaped JSON.

Fixtures and generated orgs are stored as serialized :class:`Environment`
objects. This keeps the offline path completely deterministic and independent of
any AWS account. The live AWS ingestor (opt-in) produces the same
:class:`Environment` shape, so every engine downstream is source-agnostic.
"""

from __future__ import annotations

import json
from pathlib import Path

from trustmesh.ir.models import Environment


def load_environment(path: str | Path) -> Environment:
    """Load an environment from an IR-shaped JSON file."""

    text = Path(path).read_text(encoding="utf-8")
    return Environment.model_validate_json(text)


def dump_environment(environment: Environment, path: str | Path) -> None:
    """Write an environment to disk as pretty-printed, stable JSON."""

    payload = environment.model_dump(mode="json", exclude_none=True)
    text = json.dumps(payload, indent=2, sort_keys=False)
    Path(path).write_text(text + "\n", encoding="utf-8")
