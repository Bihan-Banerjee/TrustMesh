# TrustMesh

[![CI](https://github.com/Bihan-Banerjee/TrustMesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Bihan-Banerjee/TrustMesh/actions/workflows/ci.yml)

Graph-based cloud IAM privilege-escalation analyzer. TrustMesh ingests AWS IAM
configuration, models identities and resources as a graph, evaluates AWS policy
semantics correctly, and finds privilege-escalation paths: chains of permissions
that let a low-privilege identity reach a sensitive resource or escalate to
administrator. For every path it produces a risk score, a plain-language
explanation traced to the exact policy statements, and a remediation whose effect
it measures by re-running the analysis.

![TrustMesh landing](docs/screenshots/landing.png)

![Architecture](docs/architecture.svg)

## Highlights

- **Correct policy evaluation.** Explicit-deny precedence, identity plus
  resource-based combination, permission boundaries and SCPs, wildcard and
  `NotAction` expansion, and a full set of condition operators (string, ARN,
  numeric, IP/CIDR, date, `Null`, `IfExists`, and `ForAllValues`/`ForAnyValue`).
  Anything unsupported is surfaced as a conditional edge, never silently dropped.
- **Native performance core.** The hot path (IAM action and ARN matching) is a
  Rust extension (`trustmesh_core`, PyO3) with a pure-Python reference behind the
  same interface. A property-based conformance test proves they never disagree,
  so the native build is always optional.
- **Real attack paths.** Reachability traversal plus a library of **16 published
  AWS escalation techniques** (the Rhino Security Labs catalog), detecting toxic
  combinations, not just single over-permissive statements.
- **Explainable and actionable.** Composite risk scoring (blast radius, target
  sensitivity, ease, external exposure) with a separate confidence score, a
  deterministic narrative for every path, and a remediation simulator that emits
  a JSON patch and a unified diff and proves the fix.
- **Production-shaped.** FastAPI service with async job processing, SQLite or
  Postgres persistence, structured logging, Prometheus metrics, Docker and a Helm
  chart.
- **A demo you remember.** A React + WebGL frontend: a Sigma.js graph explorer, a
  react-three-fiber 3D attack-path view, a dashboard with a before/after
  remediation toggle, and a time-travel timeline of the attack surface.

## Measured results

| Metric | Value |
| --- | --- |
| Native matcher throughput vs. Python reference | ~4.4x (2.0M vs. 0.47M matches/sec) |
| Full analysis, 10,000 identities | ~3.6s |
| Full analysis, 100,000 identities | ~100s |
| Escalation techniques modeled | 16 |
| Remediation on the demo org | 5 escalation paths to 0 (100%) with 3 targeted edits |
| Tests | 127 (pytest + Hypothesis + Rust) |

(Reproduce with `python benchmarks/run.py` and `pwsh scripts/demo.ps1`.)

## The UI

Generate the screenshots below with `node scripts/capture_screenshots.mjs`
(see [docs/screenshots/](docs/screenshots/)).

| 2D topology explorer | 3D topology (WebGL + bloom) |
| --- | --- |
| ![explorer](docs/screenshots/graph-explorer.png) | ![3d topology](docs/screenshots/topology-3d.png) |

| 3D attack path | Findings |
| --- | --- |
| ![3d path](docs/screenshots/attack-path-3d.png) | ![findings](docs/screenshots/findings.png) |

| Remediation dashboard | Timeline |
| --- | --- |
| ![dashboard](docs/screenshots/dashboard.png) | ![timeline](docs/screenshots/timeline.png) |

## Quick start

```bash
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev,graph,api]"

# Optional but recommended: build the native Rust core (needs cargo)
pip install maturin
cd packages/core && maturin develop --release && cd ../..

.venv\Scripts\trustmesh scenarios emit
.venv\Scripts\python -m pytest
```

Run the whole pipeline end to end:

```bash
pwsh scripts/demo.ps1      # Windows
bash scripts/demo.sh       # Linux / macOS
```

Serve the API and the UI:

```bash
trustmesh serve                      # http://localhost:8000
cd frontend && npm install && npm run dev   # http://localhost:5173
```

The UI loads a bundled sample by default (no backend needed); point it at the API
with `http://localhost:5173/?api=http://localhost:8000&env=starter-org`.

## CLI

```
trustmesh scenarios list | emit          # the built-in CTF scenario library
trustmesh analyze  <env.json> --explain  # find, score, and explain escalation paths
trustmesh remediate <env.json> --diff    # recommend fixes and measure the effect
trustmesh timeline <scenario>            # attack-surface drift over time
trustmesh report   <env.json> [--llm]    # plain-language stakeholder report
trustmesh graph build <env.json> -o g.json
trustmesh serve                          # the HTTP API
```

## Layout

```
packages/core        Rust extension (PyO3): IAM action/ARN matching
packages/trustmesh   Python package
  ir/ ingest/        canonical schema, fixtures, synthetic generator, live AWS
  policy/            evaluator, condition engine, action catalog, matching seam
  graph/ reach/      graph builder, reachability, technique library
  risk/ narrative/   scoring, confidence, deterministic + LLM explanations
  remediate/         recommender, what-if simulator, diff artifacts
  snapshots/         temporal drift and the attack-surface timeline
  api/ worker/ store/ obs/   FastAPI, async jobs, persistence, observability
frontend             React + Vite + Sigma.js + react-three-fiber
infra                Terraform vulnerable org, Docker, Helm
scenarios            CTF scenarios with golden verified paths
benchmarks           scale and matcher benchmarks
docs                 architecture and evaluation-logic notes
```

## How it works

For a complete, plain-language plus technical explanation of the whole project
(aim, scope, every technology and why, limitations, and roadmap), see
[docs/PROJECT.md](docs/PROJECT.md). See [docs/architecture.md](docs/architecture.md)
for the component walkthrough and [docs/evaluation-logic.md](docs/evaluation-logic.md)
for exactly which AWS policy semantics are supported. The reachability model treats administrative access as
terminal, follows control-gaining edges (assume, run-as, mint-credential,
rewrite-trust) to grow an attacker's controlled set, and flags a path when it
reaches an admin-equivalent identity or grants admin to a principal it already
controls. Every edge carries the statement ids that permitted it, which is what
makes the findings explainable and the remediations exact.

## Resume bullets

- Engineered a graph-based AWS IAM privilege-escalation analyzer that parses
  policy semantics (wildcards, `NotAction`, conditions, deny precedence,
  boundaries, SCPs) and models identities and resources as a graph to detect
  toxic permission combinations across 16 published escalation techniques.
- Built an explainable risk-scoring and least-privilege remediation engine with a
  what-if simulator that measured a reduction of escalation paths from 5 to 0
  (100%) on the demo environment via 3 targeted, provenance-backed policy edits.
- Implemented the performance-critical matcher as a Rust/PyO3 extension with a
  property-tested pure-Python reference, reaching ~4.4x throughput and analyzing a
  100,000-identity environment in about 100 seconds; shipped a FastAPI service
  with async jobs, Prometheus observability, and a Docker/Helm deployment.
- Delivered a React WebGL frontend (Sigma.js graph explorer, react-three-fiber 3D
  attack path, remediation dashboard, and a temporal drift timeline) over a
  127-test, strictly typed codebase.

## License

MIT. See [LICENSE](LICENSE).
