"""The service action catalog and action-set expansion.

The catalog is the known universe of IAM actions TrustMesh reasons about, loaded
from ``trustmesh/data/actions.json``. It is deliberately a curated subset, not
the full IAM surface: every action that can create an escalation edge is present,
and the coverage is documented in ``docs/evaluation-logic.md``.

Two operations depend on the catalog:

- expanding a wildcard action pattern (``s3:*``, ``s3:Get*``) to concrete
  actions, and
- expanding ``NotAction``, which means "every action in the universe except
  these", and therefore cannot be evaluated without knowing the universe.

Both are implemented on top of the bulk matcher in
:mod:`trustmesh.policy.matching`, so they use the native core when it is present.
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources

from trustmesh.policy.matching import action_match, expand_matches


class ActionCatalog:
    """An immutable view over the known IAM action universe."""

    def __init__(self, services: dict[str, list[str]]) -> None:
        # Store fully-qualified, canonical-case action strings, for example
        # "s3:GetObject". Matching is case-insensitive so the stored case is only
        # for display.
        self._actions: tuple[str, ...] = tuple(
            f"{service}:{action}"
            for service, actions in services.items()
            for action in actions
        )
        self._by_service: dict[str, tuple[str, ...]] = {
            service: tuple(f"{service}:{action}" for action in actions)
            for service, actions in services.items()
        }

    @property
    def all_actions(self) -> tuple[str, ...]:
        return self._actions

    def service_actions(self, service: str) -> tuple[str, ...]:
        return self._by_service.get(service.lower(), ())

    def knows(self, action: str) -> bool:
        """True if the exact action is in the catalog (case-insensitive)."""

        return any(action_match(known, action) for known in self._actions)

    def expand(self, patterns: list[str]) -> set[str]:
        """Expand action patterns to the set of concrete catalog actions.

        A pattern that matches nothing in the catalog (an unknown service, or an
        action outside the curated subset) contributes nothing here. The caller
        keeps the raw patterns too, so evaluation of a concrete requested action
        never depends on the catalog being complete; the catalog only drives
        enumeration and ``NotAction``.
        """

        return set(expand_matches(patterns, list(self._actions), True))

    def expand_not_action(self, not_action_patterns: list[str]) -> set[str]:
        """Return every catalog action NOT matched by any pattern.

        This is the meaning of a statement's ``NotAction``: it applies to all
        actions except those listed.
        """

        excluded = self.expand(not_action_patterns)
        return {action for action in self._actions if action not in excluded}


@lru_cache(maxsize=1)
def load_catalog() -> ActionCatalog:
    """Load the bundled action catalog, cached for the process lifetime."""

    data_text = (
        resources.files("trustmesh.data").joinpath("actions.json").read_text("utf-8")
    )
    payload = json.loads(data_text)
    services = payload.get("services", {})
    return ActionCatalog(services)
