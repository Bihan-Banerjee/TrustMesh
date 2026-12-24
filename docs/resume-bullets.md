# Project summary bullets

Short, results-focused summaries of what TrustMesh does, for portfolios and
write-ups. The numbers come from the demo environment and the benchmarks in
`benchmarks/`; see the README for how to reproduce them.

- Engineered a graph-based multi-cloud IAM privilege-escalation analyzer with native
  evaluators for AWS IAM, Azure RBAC, and GCP Cloud IAM (wildcards, `NotAction`/
  NotActions, conditions with per-principal org context, deny precedence, boundaries,
  SCPs, cross-account and public exposure, role-to-permission expansion and resource
  hierarchy) that detects toxic permission combinations across 16 published AWS
  escalation techniques plus Azure and GCP vectors, all feeding one scoring engine.
- Built an explainable risk-scoring and least-privilege remediation engine with a
  what-if simulator that measured a reduction of escalation paths from 6 to 0 (100%)
  on the demo environment via 4 targeted, provenance-backed edits, with incremental
  re-analysis proved equivalent to a full rebuild.
- Implemented the performance-critical matcher as a Rust/PyO3 extension with a
  property-tested pure-Python reference (~4.9x throughput), plus a tiled/summarized
  graph and incremental what-if so the tool scales; shipped a production-grade
  FastAPI service with read-only live AWS ingestion (boto3, moto-tested), API-key
  auth and per-tenant isolation, per-key rate limiting, request-id correlation,
  RFC 7807 errors, Prometheus metrics, OpenTelemetry tracing, Alembic migrations, and
  a CI pipeline with SARIF, SBOM, and dependency auditing.
- Made it pipeline-ready: a CI policy gate emitting SARIF for GitHub code scanning,
  continuous drift monitoring with webhook alerts, and cross-validation against AWS
  Access Analyzer and last-accessed data, over a 1,280-test, strictly typed codebase
  at 100% line and branch coverage, published to PyPI with native wheels for six
  platforms.
- Delivered a React WebGL frontend (Sigma.js explorer with graph tiling, a
  react-three-fiber 3D attack-path replay, a command palette, grouped findings, a
  remediation dashboard, and a temporal drift timeline).
