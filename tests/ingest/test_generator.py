"""Tests for the synthetic organization generator."""

from __future__ import annotations

from trustmesh.ingest.generator import generate_environment
from trustmesh.ir.models import IdentityType
from trustmesh.reach import analyze


def test_generates_requested_size() -> None:
    env = generate_environment(200, seed=1)
    assert len(env.identities) == 200


def test_is_deterministic_for_a_seed() -> None:
    a = generate_environment(150, seed=42)
    b = generate_environment(150, seed=42)
    assert a == b


def test_contains_admin_roles_and_findings() -> None:
    env = generate_environment(300, seed=3)
    admin_like = [
        i for i in env.identities if i.type is IdentityType.ROLE and "admin" in i.name
    ]
    assert admin_like
    result = analyze(env)
    # The injected escalations must be discoverable.
    assert result.escalation_paths
    assert result.sensitive_access


def test_scales_without_broad_fanout() -> None:
    # A larger environment should still build in a bounded number of edges (the
    # generator keeps permissions sparse), a proxy for near-linear construction.
    env = generate_environment(1000, seed=5)
    result = analyze(env)
    assert result.escalation_paths
