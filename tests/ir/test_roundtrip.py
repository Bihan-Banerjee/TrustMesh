"""The IR must survive a JSON round-trip without losing information.

This guards the serialization contract that fixtures, the snapshot store, and
the API all depend on.
"""

from __future__ import annotations

from pathlib import Path

from trustmesh.ingest.fixture import dump_environment, load_environment
from trustmesh.ingest.scenarios import build_starter_org


def test_starter_org_json_roundtrip(tmp_path: Path) -> None:
    original = build_starter_org()
    path = tmp_path / "environment.json"

    dump_environment(original, path)
    restored = load_environment(path)

    assert restored == original


def test_roundtrip_preserves_statement_sids(tmp_path: Path) -> None:
    original = build_starter_org()
    path = tmp_path / "environment.json"
    dump_environment(original, path)
    restored = load_environment(path)

    original_sids = _all_sids(original)
    restored_sids = _all_sids(restored)

    assert original_sids == restored_sids
    assert "SelfAttach" in original_sids
    assert "AllowCrossAccount" in original_sids


def _all_sids(environment: object) -> set[str]:
    from trustmesh.ir.models import Environment

    assert isinstance(environment, Environment)
    sids: set[str] = set()
    for policy in environment.policies.values():
        sids.update(stmt.sid for stmt in policy.statements)
    for identity in environment.identities:
        sids.update(stmt.sid for stmt in identity.trust_policy)
        for inline in identity.inline_policies:
            sids.update(stmt.sid for stmt in inline.statements)
    return sids
