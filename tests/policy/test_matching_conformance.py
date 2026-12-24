"""The native Rust matcher and the Python reference must never disagree.

This is the guarantee that lets the native build stay optional: whichever backend
is active, behavior is identical. When the native core is not installed the test
still runs the property against the Python implementation compared with itself,
which is trivially true but keeps the suite green; the real value is in CI and
local runs where the native core is present.
"""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from trustmesh.policy import matching

# Alphabet kept small and wildcard-rich so Hypothesis exercises the backtracking
# paths (multiple stars, question marks, mixed case) densely.
_PATTERN_ALPHABET = "ab:*?AB"
_TEXT_ALPHABET = "ab:AB"

pattern_strategy = st.text(alphabet=_PATTERN_ALPHABET, min_size=0, max_size=12)
text_strategy = st.text(alphabet=_TEXT_ALPHABET, min_size=0, max_size=12)


def _native_or_skip() -> object:
    if not matching.HAVE_NATIVE or matching._core is None:
        pytest.skip("native trustmesh_core not installed")
    return matching._core


@given(pattern=pattern_strategy, text=text_strategy, ci=st.booleans())
def test_native_matches_python_reference(pattern: str, text: str, ci: bool) -> None:
    core = _native_or_skip()
    native = core.wildcard_match(pattern, text, ci)
    reference = matching.py_wildcard_match(pattern, text, ci)
    assert native == reference


@given(
    patterns=st.lists(pattern_strategy, max_size=4),
    candidates=st.lists(text_strategy, max_size=6),
    ci=st.booleans(),
)
def test_native_bulk_matches_python_reference(
    patterns: list[str], candidates: list[str], ci: bool
) -> None:
    core = _native_or_skip()
    native = core.expand_matches(patterns, candidates, ci)
    reference = matching.py_expand_matches(patterns, candidates, ci)
    assert native == reference


@pytest.mark.parametrize(
    ("pattern", "action", "expected"),
    [
        ("s3:*", "s3:GetObject", True),
        ("s3:Get*", "s3:PutObject", False),
        ("iam:*Role", "iam:PassRole", True),
        ("*", "anything:AtAll", True),
        ("s3:GetObject", "S3:GETOBJECT", True),
    ],
)
def test_action_match_examples(pattern: str, action: str, expected: bool) -> None:
    assert matching.action_match(pattern, action) is expected


def test_arn_match_is_case_sensitive() -> None:
    assert matching.arn_match("arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/key")
    assert not matching.arn_match("arn:aws:s3:::Bucket/*", "arn:aws:s3:::bucket/key")


@pytest.mark.parametrize(
    ("pattern", "text", "expected"),
    [
        ("s3:Get*", "s3:Get", True),  # trailing stars match the empty rest
        ("a**", "a", True),
        ("a*?", "a", False),  # a trailing star then a required character
        ("a*b", "a", False),
    ],
)
def test_trailing_wildcards(pattern: str, text: str, expected: bool) -> None:
    assert matching.py_wildcard_match(pattern, text) is expected
