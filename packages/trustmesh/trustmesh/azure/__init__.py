"""Azure RBAC analysis.

Azure's role model is close enough to AWS IAM to share the graph, reachability,
risk, and narrative engine, but its *evaluation* differs in two ways that matter
for correctness, so it gets its own evaluator rather than being forced through the
AWS one:

- NotActions subtract. An Azure role grants ``Actions`` minus ``NotActions``; the
  difference between Contributor and Owner is exactly that Contributor's
  NotActions remove ``Microsoft.Authorization/*/write``. The AWS evaluator treats
  Action and NotAction as alternatives, not a subtraction, so it would wrongly let
  Contributor assign roles.
- Scope is hierarchical. An assignment at a subscription applies to every resource
  group and resource beneath it; AWS resource matching is per-ARN.

This package parses an Azure export, evaluates those semantics correctly, builds
the shared :class:`~trustmesh.graph.model.IdentityGraph`, and reuses the existing
reachability and scoring so Azure findings look and score like AWS ones.
"""

from __future__ import annotations

from trustmesh.azure.analyze import analyze_azure, score_azure
from trustmesh.azure.rbac import AzureModel, parse_azure_export

__all__ = ["AzureModel", "analyze_azure", "parse_azure_export", "score_azure"]
