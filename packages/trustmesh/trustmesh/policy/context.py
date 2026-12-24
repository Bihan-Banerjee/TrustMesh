"""Request context and condition outcome types.

A :class:`RequestContext` holds the condition keys whose values are known at
analysis time (for example a fixed ``aws:PrincipalOrgID`` we choose to assume, or
a source IP for a what-if question). In graph building the context is usually
empty or minimal, so most conditions cannot be proven true or false. That is the
point: TrustMesh reports those edges as conditional rather than dropping or
asserting them.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum


class ConditionOutcome(StrEnum):
    """Outcome of evaluating one condition entry against a context."""

    TRUE = "true"
    FALSE = "false"
    UNPROVEN = "unproven"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class RequestContext:
    """Known condition-key values for an analysis question.

    Values are multivalued to match IAM, where a context key can carry several
    values. ``present`` lists keys that are known to exist even if their value is
    not being pinned, which lets ``Null`` conditions be evaluated.
    """

    values: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def has(self, key: str) -> bool:
        return key.lower() in {k.lower() for k in self.values}

    def get(self, key: str) -> tuple[str, ...]:
        lowered = key.lower()
        for existing_key, existing_values in self.values.items():
            if existing_key.lower() == lowered:
                return existing_values
        return ()

    def merged(self, extra: Mapping[str, tuple[str, ...]]) -> RequestContext:
        """Return a new context with ``extra`` layered on top of these values."""

        # Keys are case-insensitive, so an override replaces any spelling of it.
        replaced = {key.lower() for key in extra}
        combined = {k: v for k, v in self.values.items() if k.lower() not in replaced}
        combined.update(extra)
        return RequestContext(combined)

    @staticmethod
    def empty() -> RequestContext:
        return RequestContext()


@dataclass(frozen=True)
class ConditionResult:
    """Aggregate result of a statement's whole ``Condition`` block.

    ``blocked`` is true when at least one condition evaluated definitively false,
    meaning the statement does not apply. ``unproven`` collects human-readable
    descriptions of the conditions that could not be proven, so an edge can be
    marked conditional and explained.
    """

    blocked: bool
    unproven: tuple[str, ...] = ()

    @property
    def fully_proven(self) -> bool:
        return not self.blocked and not self.unproven

    @property
    def conditional(self) -> bool:
        return not self.blocked and bool(self.unproven)
