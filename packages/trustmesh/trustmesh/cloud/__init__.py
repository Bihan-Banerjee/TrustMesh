"""Multi-cloud glue: analyze and report on Azure and GCP exports the same way.

The AWS path has its own rich reporting pipeline (``trustmesh.reporting``). This
package gives Azure and GCP a parallel one: it scores an export, builds a
report-shaped payload the frontend already understands, and runs a measured greedy
remediation by removing the enabling grants from the export and re-scoring, so the
before/after is real rather than asserted.
"""

from __future__ import annotations

from trustmesh.cloud.report import CLOUDS, build_cloud_report, score_cloud

__all__ = ["CLOUDS", "build_cloud_report", "score_cloud"]
