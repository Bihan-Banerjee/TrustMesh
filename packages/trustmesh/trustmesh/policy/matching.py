"""Wildcard matching for IAM actions and ARNs.

This module is the single seam between the pure-Python reference implementation
and the native Rust core (``trustmesh_core``). The evaluator and graph builder
call :func:`action_match`, :func:`arn_match`, and :func:`expand_matches` here and
never import the native module directly, so:

- everything works with the reference implementation when the native build is
  absent, and
- a conformance test (``tests/policy/test_matching_conformance.py``) can compare
  the two implementations directly and assert they never disagree.

IAM semantics encoded here:
- Actions are matched case-insensitively (``s3:GetObject`` equals
  ``s3:getobject``).
- ARNs are matched case-sensitively.
- The only wildcards are ``*`` (zero or more characters) and ``?`` (exactly one
  character). No other regex metacharacter is special.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import cast

try:  # pragma: no cover - exercised indirectly by the conformance test
    import trustmesh_core as _core

    HAVE_NATIVE = True
    _native_version: str | None = getattr(_core, "__version__", None)
except ImportError:  # pragma: no cover
    _core = None
    HAVE_NATIVE = False
    _native_version = None


def py_wildcard_match(pattern: str, text: str, case_insensitive: bool = True) -> bool:
    """Pure-Python reference glob matcher for ``*`` and ``?``.

    Linear backtracking match, the same algorithm the Rust core uses, so the two
    agree by construction as well as by test.
    """

    if case_insensitive:
        pattern = pattern.lower()
        text = text.lower()

    p = t = 0
    star_p: int | None = None
    star_t = 0
    plen, tlen = len(pattern), len(text)

    while t < tlen:
        if p < plen and (pattern[p] == "?" or pattern[p] == text[t]):
            p += 1
            t += 1
        elif p < plen and pattern[p] == "*":
            star_p = p
            star_t = t
            p += 1
        elif star_p is not None:
            p = star_p + 1
            star_t += 1
            t = star_t
        else:
            return False

    while p < plen and pattern[p] == "*":
        p += 1
    return p == plen


def py_expand_matches(
    patterns: list[str], candidates: list[str], case_insensitive: bool = True
) -> list[str]:
    """Pure-Python reference for the bulk matcher."""

    return [
        candidate
        for candidate in candidates
        if any(py_wildcard_match(p, candidate, case_insensitive) for p in patterns)
    ]


def _select_wildcard_match() -> Callable[[str, str, bool], bool]:
    if HAVE_NATIVE and _core is not None:
        return cast(Callable[[str, str, bool], bool], _core.wildcard_match)
    return py_wildcard_match


def _select_expand_matches() -> Callable[[list[str], list[str], bool], list[str]]:
    if HAVE_NATIVE and _core is not None:
        return cast(
            Callable[[list[str], list[str], bool], list[str]], _core.expand_matches
        )
    return py_expand_matches


_wildcard_match = _select_wildcard_match()
_expand_matches = _select_expand_matches()


def action_match(pattern: str, action: str) -> bool:
    """Match an IAM action pattern against a concrete action, case-insensitively."""

    return _wildcard_match(pattern, action, True)


def arn_match(pattern: str, arn: str) -> bool:
    """Match an IAM resource pattern against a concrete ARN, case-sensitively."""

    return _wildcard_match(pattern, arn, False)


def expand_matches(
    patterns: list[str], candidates: list[str], case_insensitive: bool = True
) -> list[str]:
    """Return the subset of ``candidates`` matched by any pattern in ``patterns``."""

    return _expand_matches(patterns, candidates, case_insensitive)


def backend_name() -> str:
    """Return which matcher backend is active, for diagnostics and benchmarks."""

    if HAVE_NATIVE:
        return f"native trustmesh_core {_native_version or 'unknown'}"
    return "python reference"
