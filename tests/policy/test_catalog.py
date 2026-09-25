"""Tests for the service action catalog and action expansion."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from trustmesh.policy.catalog import load_catalog


def test_catalog_loads_and_knows_core_actions() -> None:
    catalog = load_catalog()
    assert catalog.knows("iam:PassRole")
    assert catalog.knows("s3:GetObject")
    assert not catalog.knows("madeup:DoesNotExist")


def test_expand_service_wildcard() -> None:
    catalog = load_catalog()
    expanded = catalog.expand(["s3:*"])
    assert "s3:GetObject" in expanded
    assert all(a.startswith("s3:") for a in expanded)
    assert "iam:PassRole" not in expanded


def test_expand_prefix_wildcard() -> None:
    catalog = load_catalog()
    expanded = catalog.expand(["iam:Attach*"])
    assert "iam:AttachUserPolicy" in expanded
    assert "iam:AttachRolePolicy" in expanded
    assert "iam:PassRole" not in expanded


def test_not_action_is_complement() -> None:
    catalog = load_catalog()
    all_actions = set(catalog.all_actions)
    complement = catalog.expand_not_action(["iam:*"])
    iam_actions = {a for a in all_actions if a.startswith("iam:")}
    assert complement == all_actions - iam_actions


@given(
    st.lists(st.sampled_from(["s3:*", "iam:PassRole", "lambda:Create*", "*"]), max_size=3)
)
def test_expand_is_subset_of_catalog(patterns: list[str]) -> None:
    catalog = load_catalog()
    expanded = catalog.expand(patterns)
    assert expanded <= set(catalog.all_actions)
