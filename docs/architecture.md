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

- Ingestor: reads synthetic fixtures, generated orgs, or a live account and
  normalizes everything into the canonical IR (`trustmesh.ir`). Nothing
  downstream is source-aware.
- Policy evaluator: applies AWS evaluation semantics (deny precedence, identity
  plus resource combination, boundaries and SCPs, wildcard and NotAction
  expansion, condition evaluation). The bulk action and ARN matching runs in the
  Rust core with a Python fallback behind the same interface.
- Graph builder: turns evaluated grants into a directed graph of identities and
  resources, with each edge carrying the exact statement ids that granted it.
- Reachability engine: multi-source traversal plus declarative technique
  matchers that recognize published escalation patterns and toxic combinations.
- Risk and explainability: composite score plus a deterministic narrative built
  from edge provenance.
- Remediation simulator: proposes a concrete policy change, applies it to a copy
  of the graph, re-runs reachability, and reports the measured before and after.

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
