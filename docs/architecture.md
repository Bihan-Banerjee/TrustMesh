# Architecture

TrustMesh is a pipeline that turns raw IAM configuration into scored, explained,
and remediable privilege-escalation findings.

```
[Terraform synthetic env]         [Live AWS account (opt-in, read-only)]
            |                                    |
            +----------------> [Ingestor] <------+
                                    |
                          [Canonical IR: identities, policies, resources, trusts]
                                    |
                      [Policy Normalizer + Evaluator]  <- trustmesh_core (Rust) or py fallback
                                    |
                          [Identity-Resource Graph builder]
                                    |
        +---------------------------+----------------------------------+
        |                          |                                   |
 [Reachability Engine]     [Risk Scoring Engine]          [Remediation Simulator]
        +---------------------------+----------------------------------+
                                    |
                     [Persistence: Postgres + snapshot store]
                                    |
                 [FastAPI API + async workers (analysis off the request path)]
                                    |
        +---------------------------+----------------------------------+
        |                                                             |
 [React + Sigma.js 2D / R3F 3D UI]                        [Prometheus + Grafana]
```

## Component boundaries

- Ingestor: reads synthetic fixtures, generated orgs, or real accounts read-only:
  AWS IAM over boto3 (`ingest/live_aws.py`, the `aws` extra, moto-tested), and Azure
  RBAC and GCP IAM over their management SDKs behind an injectable reader seam
  (`ingest/live_azure.py`, `ingest/live_gcp.py`, the `azure`/`gcp` extras). AWS
  normalizes into the canonical IR; Azure and GCP produce the export shapes their own
  analyzers consume. Nothing downstream is source-aware.
- Policy evaluator: applies AWS evaluation semantics (deny precedence, identity
  plus resource combination, boundaries and SCPs, wildcard and NotAction
  expansion, condition evaluation). The bulk action and ARN matching runs in the
  Rust core with a Python fallback behind the same interface.
- Graph builder: turns evaluated grants into a directed graph of identities and
  resources, with each edge carrying the exact statement ids that granted it.
- Reachability engine: multi-source traversal plus declarative technique
  matchers that recognize published escalation patterns and toxic combinations.
  The graph builder also models cross-account and public exposure (trust and
  resource policies that name another account's root or `*` become external nodes
  and edges), service-trust-aware PassRole-plus-compute run-as, and per-principal
  request context so `aws:PrincipalOrgID`-style conditions resolve.
- Risk and explainability: composite score, an exploitability-weighted confidence
  score (`risk/preconditions.py` classifies unproven conditions), a deterministic
  narrative built from edge provenance, and `narrate_decision` behind the `why`
  command.
- Remediation simulator: proposes a concrete policy change, applies it to a copy
  of the graph, re-runs reachability, and reports the measured before and after.
  The what-if is incremental (`graph/incremental.py` rebuilds only the edges an
  edit changes, proved equivalent to a full rebuild), and `remediate/pull_request.py`
  packages a plan as a PR body, diff, and patch.
- Scale: `graph/tiling.py` returns a bounded, summarized subgraph (around a focus
  node or the escalation-relevant core) so the UI never loads the whole graph; the
  frontend mirrors it. The frontend's offline reach walk (`frontend/src/lib/reach.ts`)
  mirrors `reach/query.py`, so reach queries give the same answers with or without
  the API.
- Multi-cloud: `trustmesh.azure` evaluates Azure RBAC with its own semantics
  (NotActions subtraction, scope inheritance) and `trustmesh.gcp` evaluates GCP Cloud
  IAM (role-to-permission expansion over a curated catalog plus custom roles, and
  resource-hierarchy inheritance); both detect their primary escalation vectors and
  feed the shared reachability and scoring. `trustmesh.cloud` builds the same report
  payload for Azure and GCP and runs a measured remediation by removing enabling
  grants and re-scoring, served at `POST /clouds/{azure|gcp|k8s}/report`.
- Pipeline and operations: `formats/sarif.py` emits SARIF for the `check` CI gate,
  `formats/` renders any report payload as OCSF, ASFF, CSV, Markdown, HTML, JUnit or
  Splunk HEC (`formats/export.py` picks by name), `compliance/` relates findings to
  CIS AWS and NIST 800-53 controls from data files,
  `monitor/` detects attack-surface drift and notifies (console, webhook, and
  through `monitor/integrations.py` Slack, Teams, PagerDuty, Jira or a signed
  webhook), `schedule/` runs per-tenant cron scans that claim due runs
  atomically, diff fingerprints against the previous run and deliver new ones
  through a per-integration ledger (secrets Fernet-encrypted at rest),
  `validate/` reconciles against AWS Access Analyzer and last-accessed data, and the
  API authenticates by API key with per-tenant isolation of environments and runs.
- Backend robustness: configuration is one validated `Settings` object (`config.py`)
  from `TRUSTMESH_*` env vars; `api/middleware.py` adds request-id correlation,
  structured access logs, route-templated Prometheus latency/in-flight metrics, and
  security headers; errors are RFC 7807 problem+json; `/healthz`, `/readyz` (database
  check) and `/version` serve orchestration; the job pool drains on graceful
  shutdown; `obs/tracing.py` exports OpenTelemetry OTLP when enabled; and the schema
  is managed with Alembic migrations shipped in the package
  (`trustmesh/migrations/`, applied with `trustmesh db upgrade`).

## Why a Rust core with a Python fallback

Python owns ingestion, orchestration, scoring, remediation, the API, and most
graph work, where it is expressive and fast enough. The two paths that dominate
runtime at scale (bulk IAM action or ARN matching, and large-graph reachability)
run in a small Rust extension (`packages/core`, built with maturin as
`trustmesh_core`). Every native function has a pure-Python reference with an
identical signature, so:

- the project always runs without the native build, and
- a conformance test asserts the two implementations never disagree, which also
  gives a clean before and after benchmark for the systems narrative.
