"""GCP IAM analysis.

Like the Azure package, this evaluates GCP Cloud IAM with its real semantics
(role-to-permission expansion over a curated catalog plus custom roles, and
resource-hierarchy inheritance from the project down to individual service
accounts) and detects the documented GCP privilege-escalation vectors, then reuses
the shared graph, reachability, risk, and narrative engine so GCP findings look and
score like AWS ones.

GCP differs from AWS in ways that need their own handling:

- Permissions come from roles, not inline action lists. A binding grants a role
  (``roles/owner`` or a custom role) to a member; the role expands to a set of
  ``service.resource.verb`` permissions.
- A service account is both a principal (it can be granted roles) and a resource
  (it can be impersonated), so the escalation vectors are impersonation, actAs on
  new compute, key creation, and rewriting a project or service-account IAM policy.
"""

from __future__ import annotations

from trustmesh.gcp.analyze import analyze_gcp, score_gcp
from trustmesh.gcp.iam import GcpModel, parse_gcp_export

__all__ = ["GcpModel", "analyze_gcp", "parse_gcp_export", "score_gcp"]
