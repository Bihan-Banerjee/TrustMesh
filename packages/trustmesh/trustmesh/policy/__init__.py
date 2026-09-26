"""Policy normalization and evaluation.

Public surface:
- :func:`evaluate` and :class:`Decision` from :mod:`trustmesh.policy.evaluator`
- :class:`RequestContext` from :mod:`trustmesh.policy.context`
- :func:`load_catalog` from :mod:`trustmesh.policy.catalog`
- matching helpers from :mod:`trustmesh.policy.matching`
"""

from __future__ import annotations

from trustmesh.policy.catalog import ActionCatalog, load_catalog
from trustmesh.policy.context import ConditionResult, RequestContext
from trustmesh.policy.evaluator import Decision, DecisionEffect, evaluate
from trustmesh.policy.matching import (
    action_match,
    arn_match,
    backend_name,
    expand_matches,
)

__all__ = [
    "ActionCatalog",
    "ConditionResult",
    "Decision",
    "DecisionEffect",
    "RequestContext",
    "action_match",
    "arn_match",
    "backend_name",
    "evaluate",
    "expand_matches",
    "load_catalog",
]
