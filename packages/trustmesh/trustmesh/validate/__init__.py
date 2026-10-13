"""Cross-validate TrustMesh's analysis against authoritative AWS signals.

Two independent, offline cross-checks that raise confidence in the findings and
sharpen remediation:

- Access Analyzer reconciliation compares TrustMesh's external-exposure findings
  against AWS IAM Access Analyzer's own external-access findings, so you can see
  where the two agree and where either side has a gap.
- Last-accessed (access advisor) analysis flags permissions a principal is granted
  but has not used, which are the safest least-privilege cuts.

Both consume plain exported JSON, so no AWS SDK or live credentials are required.
"""

from __future__ import annotations

from trustmesh.validate.access_analyzer import (
    ExternalReconciliation,
    reconcile_external_access,
)
from trustmesh.validate.last_accessed import UnusedPermissions, unused_permissions

__all__ = [
    "ExternalReconciliation",
    "UnusedPermissions",
    "reconcile_external_access",
    "unused_permissions",
]
