# TrustMesh

Graph-based cloud IAM privilege-escalation analyzer.

TrustMesh ingests AWS IAM configuration (users, roles, groups, managed and
inline policies, trust relationships, and resource-based policies), models
identities and resources as a graph, evaluates AWS policy semantics correctly
(explicit deny precedence, identity plus resource policy combination, wildcard
and NotAction expansion, condition evaluation), and finds privilege-escalation
paths: chains of permissions that let a low-privilege identity reach a sensitive
resource or escalate to admin.

For every path it produces:

- a composite risk score (blast radius, target sensitivity, path length,
  external exposure) and a confidence score,
- a deterministic, human-readable explanation with the exact statement ids that
  permitted each step, and
- a concrete remediation with a what-if simulation that measures the before and
  after (paths eliminated, blast radius reduced).

## Status

Early development. Phases are tracked in the build plan. Phase 0 (foundations,
canonical schema, synthetic fixtures, CI skeleton) is in place.

## Layout

```
packages/core        Rust extension (PyO3) for the hot paths (action matching, reachability)
packages/trustmesh   Python package: IR, ingest, policy, graph, reach, risk, remediate, api, cli
infra/terraform      Synthetic deliberately vulnerable org module
scenarios            Canned vulnerable environments with golden expected paths
benchmarks           Scale generators and performance runners
frontend             React WebGL graph explorer (2D) plus a 3D attack-path view
```

## Quick start

```
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev,graph]"
.venv\Scripts\trustmesh scenarios emit
.venv\Scripts\python -m pytest
```

## Design notes

The performance-critical core (bulk IAM action and wildcard matching, and
large-graph reachability) is implemented in a Rust extension exposed to Python.
A pure-Python reference implementation lives behind the same interface, so the
project always runs without the native build and the two can be benchmarked
against each other. See `docs/` for the architecture and evaluation-logic notes.
