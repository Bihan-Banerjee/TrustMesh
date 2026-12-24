# TrustMesh: the complete project explanation

This document explains TrustMesh from the ground up: what it is, the problem it
solves, how it works at both a high level (for anyone) and a low level (for
engineers), every technology it uses and why, and its aims, scope, limitations,
and roadmap. It is written so that a non-technical reader can follow the ideas and
an engineer can still find the precise detail.

If you only read one section, read "In one paragraph" and "The problem, in plain
words" below.

---

## In one paragraph

Cloud accounts (like Amazon Web Services) are governed by thousands of small
permission rules that say who can do what. On their own each rule looks harmless,
but chained together they can let a low-privilege account quietly take over the
whole cloud. TrustMesh reads all of those rules from a file (no live access to your
cloud required), turns the accounts and resources into a network diagram (a
"graph"), works out every chain of permissions that leads to administrator access
or to sensitive data, scores how dangerous each chain is, explains it in plain
language pointing at the exact rule that caused it, and then proposes a precise fix
and proves the fix works by re-running the analysis. It ships with a fast web
interface (2D and 3D views) and a command-line tool.

---

## The problem, in plain words

Imagine an office building where every door has a keycard rule. Alice's card
cannot open the vault. But Alice's card can open the mailroom; in the mailroom
there is a spare card for Bob; Bob's card can reprogram other cards; so Alice can
make herself a card that opens the vault. No single door was "wrong", yet Alice can
reach the vault.

Cloud identity and access management (IAM) works the same way. A permission like
"can create a new login for another user" or "can attach a policy to a role" seems
reasonable in isolation. Combined, they form a "privilege-escalation path": a route
from a weak starting point to full control. Attackers hunt for these paths. Defence
teams struggle to find them because the rules are numerous, written in dense JSON,
and interact in non-obvious ways across accounts.

TrustMesh exists to find those paths automatically, before an attacker does, and to
tell a security team exactly which rule to change to close each one.

---

## Project aim and goals

Primary aim: given a description of a cloud environment's identities, resources,
and policies, find every privilege-escalation and sensitive-access path, rank them
by real-world risk, explain each one in human terms traced to the exact policy
statement, and recommend a minimal, provable fix.

Concrete goals:

1. Correctness first. Evaluate AWS policy semantics the way AWS does (explicit deny
   wins, permission boundaries and service control policies restrict, conditions
   are honoured), because a security tool that is subtly wrong is worse than none.
2. Offline and private by default. Everything works from a JSON file with no cloud
   credentials and no network calls, so it is safe to run on sensitive data and in
   air-gapped environments. Live cloud reading is an opt-in extra.
3. Explainability. Every finding points at the exact statement ("Sid") that caused
   it, so a human can verify and act on it.
4. Actionability. Do not just warn. Propose a specific edit (remove an action,
   scope a resource, add a condition) and measure the before and after.
5. Scale. Stay usable from a handful of identities up to 100,000 or more.
6. A memorable demo. A polished web interface that makes the analysis tangible.

---

## Scope

What TrustMesh covers today:

- AWS IAM: users, roles, groups, federated and service principals; managed and
  inline policies; resource-based policies; trust (assume-role) policies;
  permission boundaries; and service control policies (SCPs).
- AWS Organizations: OUs, SCPs at every level of the hierarchy, and resource
  control policies (RCPs), ingested across every member account.
- The full AWS action catalog (every action, generated from AWS's Service
  Authorization Reference), with a separate, curated file that marks which
  actions matter for escalation.
- A broad set of condition operators (string, numeric, date, IP/CIDR, ARN, Bool,
  Null, plus the `IfExists` and `ForAllValues`/`ForAnyValue` qualifiers).
- Sixteen published privilege-escalation techniques (the Rhino Security Labs
  catalogue).
- Risk scoring, remediation simulation, temporal drift ("time travel"), a CTF-style
  scenario library, and an optional LLM-written stakeholder summary.
- Azure RBAC with real evaluation semantics (`trustmesh.azure`): NotActions
  subtraction, scope inheritance, and the two primary Azure escalation vectors
  (role-assignment write to self-grant Owner, and managed-identity run-as). An
  Azure export is analyzed, scored, and narrated through the same engine as AWS
  (`trustmesh azure <export.json>`).
- Cross-validation against AWS's own signals (`trustmesh.validate`): reconcile
  external-exposure findings against IAM Access Analyzer, and flag granted-but-unused
  service permissions from access-advisor data (`trustmesh validate`).
- A CI policy gate (`trustmesh check`) that fails a build on new or high-severity
  escalation paths and emits SARIF 2.1.0 (`trustmesh.formats`) for GitHub code
  scanning.
- Continuous monitoring (`trustmesh monitor`, `trustmesh.monitor`): detect
  attack-surface drift versus a previous capture and push alerts (console or
  webhook) when new paths appear.
- Multi-tenant API hardening: API keys map to tenants (`TRUSTMESH_API_KEYS`) and
  every environment and run is scoped so one tenant can never see another's.
- Pull-request-ready remediation (`trustmesh remediate --pr`): a PR description,
  a machine-applicable JSON patch, and a human-readable policy diff, never applied
  automatically.
- GCP Cloud IAM with real evaluation (`trustmesh.gcp`): roles expand to permissions
  over a curated catalog plus custom roles, bindings inherit down the resource
  hierarchy, and the documented escalation vectors are detected (impersonate a
  service account, actAs on new compute, create a service-account key, setIamPolicy
  to self-grant Owner, update a held custom role). `trustmesh gcp <export.json>`.
- One report for every cloud (`trustmesh.cloud`, `POST /clouds/{azure|gcp|k8s}/report`):
  Azure, GCP and Kubernetes exports render the same report payload the frontend
  uses, with a measured remediation that removes the enabling grants and re-scores.
- Kubernetes RBAC (`trustmesh.k8s`, `trustmesh k8s <export.json>`): pod and
  workload creation, exec, nodes/proxy, token requests, token secrets,
  impersonation, and bind or escalate on an admin ClusterRole, scoped by namespace
  and `resourceNames`.
- Cross-cloud federation (`trustmesh.federate`, `trustmesh analyze --federate`):
  one graph over AWS, Kubernetes, GCP and Azure, bridged by EKS IRSA (the OIDC
  trust evaluated per service account), Pod Identity, aws-auth and access entries,
  GKE Workload Identity and AKS federated credentials.
- Scheduled scans and alerting (`trustmesh.schedule`, `trustmesh schedule`,
  `trustmesh integrations`, `/schedules`, `/integrations`): per-tenant cron
  schedules that send only new findings to Slack, Teams, PagerDuty, Jira or an
  HMAC-signed webhook, deduplicated per fingerprint with a re-notify window,
  with integration secrets encrypted at rest (Fernet) and no cloud credentials
  stored.
- Exports and compliance (`trustmesh export`, `trustmesh compliance`): OCSF
  Detection Findings, Security Hub ASFF (with `--push`), CSV, Markdown, HTML,
  JUnit and Splunk HEC; findings related to CIS AWS Foundations 3.0 and NIST SP
  800-53 Rev. 5 controls, from data files that hold only control IDs and our own
  short titles.

What is intentionally out of scope (today):

- It is a static analyzer, not a runtime monitor. It reasons about what the
  policies allow. CloudTrail is used to prioritize (which grants were used, which
  paths were exercised hop by hop), not to detect attacks as they happen. Data
  events (such as S3 object reads) only count when the trail records them, and
  `iam:PassRole` is judged through the call that passes the role, since CloudTrail
  never logs it on its own.
- On AWS it knows the full action catalog (every action, its access level, resource
  types, and condition keys, generated from AWS's Service Authorization Reference),
  but its escalation reasoning covers a curated set of those actions. On Azure and
  GCP it models a documented subset. Anything it does not understand is surfaced as
  "unproven", never silently asserted.
- Azure deny assignments, Entra ID directory roles and PIM eligibility, and GCP
  conditional bindings, deny policies, and organization-policy constraints are not
  yet modeled (Azure data actions are); coverage focuses on the control plane and
  the primary escalation vectors of each cloud.
- It does not change your cloud. Remediations are produced as diffs, patches, and
  PR artifacts for a human to apply.

---

## How it works, at a high level

Think of a pipeline, like a factory line. Raw material (policy JSON) goes in; a
ranked, explained, fixable list of attack paths comes out.

```
Policy JSON  ->  Normalize  ->  Evaluate rules  ->  Build the graph
                                                          |
                   +--------------------------------------+
                   |                 |                     |
             Find attack paths   Score the risk      Simulate the fix
                   |                 |                     |
                   +--------------------------------------+
                                     |
                         Explain, store, serve to the UI
```

1. Normalize. Messy real-world policy JSON is converted into one clean internal
   shape (the "IR", intermediate representation) so every later step is simpler.
2. Evaluate. For any question like "can principal X do action A on resource R?",
   the evaluator answers yes or no exactly the way AWS would.
3. Build the graph. Identities and resources become dots (nodes); permissions
   become arrows (edges). An arrow means "this principal can do something that
   gains control of, or access to, that node".
4. Find paths. Starting from each low-privilege identity, follow the arrows to see
   who can reach administrator access or a sensitive resource.
5. Score. Rank each path by how much damage it enables (blast radius), how
   sensitive the target is, how easy it is, and whether the entry point is exposed
   to the outside.
6. Explain. Turn the path into a plain-language story citing the exact statements.
7. Simulate a fix. Apply a proposed change to a copy, re-run the analysis, and
   report how many paths it removed.
8. Serve. A web API and a React interface present all of this; a CLI does the same
   from the terminal.

---

## How it works, at a low level

This section follows the code. Paths are relative to the repository root.

### 1. The intermediate representation (IR)

`packages/trustmesh/trustmesh/ir/models.py` defines the vendor-neutral schema with
pydantic v2 models: `Identity`, `Resource`, `Policy`, `Statement`, `Condition`,
`Account`, `TrustRelationship`, and the top-level `Environment`. Two rules matter:

- Statement identity is preserved end to end. Every `Statement` keeps a stable
  `sid`, so any edge or finding can be traced back to the exact statement.
- Models reject unknown fields (`extra="forbid"`), so malformed input fails loudly
  rather than being silently misread.

Ingestors live in `ingest/`: `fixture.py` loads and saves environments as JSON,
`generator.py` creates synthetic organizations that scale to 100k identities,
`scenarios.py` holds the built-in CTF scenarios, and `aws.py` normalizes raw
AWS-style policy documents (the several shorthand encodings AWS allows) into IR
statements. A live, read-only AWS ingestor is the opt-in path.

### 2. The policy evaluator (the correctness-critical core)

`policy/evaluator.py` implements AWS's documented evaluation order in
`evaluate(env, principal, action, resource, context)`:

1. An explicit `Deny` that definitively applies beats everything.
2. Otherwise an `Allow` is required. Same-account requests need either an
   identity-based or a resource-based allow; cross-account requests need both.
3. A permission boundary, if attached, can only remove access.
4. Service control policies, if present, can only remove access.

Conditions are handled honestly (`policy/conditions.py`): a condition that is
proven false blocks the statement; one that cannot be proven (missing context key,
or an operator TrustMesh does not support) is recorded as "unproven" and surfaced
as a conditional edge rather than dropped. This is why the tool never hides a
possible escalation behind a condition it could not evaluate.

Wildcard and ARN matching is the first hot path (`policy/matching.py`). It is a
single seam with two implementations behind one interface: a pure-Python reference
matcher, and a compiled Rust matcher (`packages/core`, built with PyO3/maturin). A
property-based conformance test asserts the two never disagree, so the native build
is always optional and always safe.

### 3. The graph builder

`graph/builder.py` is statement-driven, not pair-driven. Instead of testing every
principal against every other node (quadratic, does not scale), it reads each
principal's own `Allow` statements to generate only the plausible edge targets,
then confirms each candidate with a full `evaluate` call so the semantics stay
exact. Admin-equivalent principals are treated as terminal and get no outward
edges, which removes the fan-out that a few broad admins would otherwise cause and
keeps construction close to linear on realistic, sparse policies. Edge verbs
include `can-assume`, `can-attach-policy-to`, `can-create-credential`,
`can-modify-policy-of`, `can-pass-role`, `can-run-as`, and `can-access`. Every edge
records the statement references that permitted it and any gating conditions.

The builder models cross-account and external exposure directly. Trust and
resource policies that name another account's root or the public (`*`) create
external principal nodes with the corresponding `can-assume` / `can-access` edge,
so an outside account that can assume an in-account admin role, or a bucket whose
policy exposes it publicly, appears as a real inbound path rather than being
invisible. A `can-run-as` edge is only drawn when the passed role's trust policy
actually trusts the compute service the principal can launch (for example the
admin role must trust `lambda.amazonaws.com` for a PassRole-plus-CreateFunction
chain to hold), which removes a class of false positives. Each principal is
evaluated with its own request context (`aws:PrincipalAccount`, `aws:PrincipalArn`,
and `aws:PrincipalOrgID` when the account's org is known), so a trust gated on
`aws:PrincipalOrgID` resolves to a proven edge for an in-org principal and is
blocked for an out-of-org one instead of being left unproven.

### 4. Reachability and techniques

`reach/reachability.py` models an attacker's growing control. From each non-admin
principal it follows "control-gaining" edges (assume, run-as, mint-credential,
rewrite-trust) and flags a path when it reaches an admin-equivalent identity or
grants admin to a principal it already controls. Sensitive-resource access is
computed by a reverse breadth-first search once per sensitive resource (rather than
a control closure once per source), which is what keeps the analysis near-linear
instead of quadratic. `reach/techniques.py` encodes the sixteen published AWS
escalation techniques as declarative rules, so each match is auditable and the set
is extensible.

### 5. Risk and explainability

`risk/scoring.py` combines blast radius (count and sensitivity of newly reachable
resources), target sensitivity, ease (path length), and external exposure into a
composite score, with a separate confidence score (`risk/confidence.py`) that
weighs each unproven gating condition by how exploitable it is: a condition an
attacker can satisfy from their own position (a spoofable client attribute, a
request tag, plain HTTPS) barely dents confidence, while a real barrier (MFA, a
shared `sts:ExternalId`, a source-IP allow list, an unresolved org boundary) cuts
it hard. `risk/preconditions.py` classifies those conditions and surfaces them per
finding, so a path's exploit preconditions are explicit. `narrative/explain.py`
turns the provenance chain into a deterministic, human-readable story, and its
`narrate_decision` powers `trustmesh why <env> <principal> <action> <resource>`,
which explains in one line whether a request is allowed or denied and names the
exact statement, boundary, or SCP responsible.
`narrative/llm.py` optionally rephrases that story for non-technical readers using
Claude, strictly grounded on the computed facts, with a deterministic template
fallback so it always works offline.

### 6. Remediation

`remediate/` recommends a specific edit per path (remove a named action, scope a
resource ARN, or add a condition), applies it to a deep copy of the environment
(`apply.py`), re-runs reachability (`simulator.py`), and reports the measured
before and after. It emits both a JSON patch and a PR-style unified diff
(`diff.py`) so the output is directly applicable.

### 7. Temporal drift

`snapshots/` stores point-in-time captures of an environment and diffs consecutive
snapshots, producing a timeline of how the attack surface grew or shrank. This
feeds the timeline view and the risk-trend story.

### 8. Service, persistence, observability

`api/app.py` is a FastAPI service: submit an environment, kick off an analysis
(which runs off the request path via the in-process job runner in `worker/`), poll
the run, fetch the graph or the full report, request a remediation, or read a
scenario timeline. `store/` persists environments, runs, remediations, and
snapshots with SQLAlchemy (SQLite by default; Postgres via `TRUSTMESH_DATABASE_URL`;
SQLite is put into WAL mode with a busy timeout so the worker threads do not collide).
`obs/` provides structured logging and Prometheus metrics.

### 9. The frontend

`frontend/` is a React, Vite, TypeScript app. It has a marketing landing page and a
"console" with ten views: topology explorer with 2D and 3D graphs, findings,
sensitive access, 3D attack path, reach queries (with saved queries), compliance,
remediation dashboard, timeline, schedules and alert integrations, and the audit log.
The 2D graph uses Sigma.js over graphology (WebGL), colors nodes by type or cloud,
highlights cross-cloud bridges, and has a CloudTrail usage overlay; the 3D views use
react-three-fiber. The UI consumes the payloads documented in
`docs/frontend-contract.md`, and works fully offline from bundled samples (the starter
org, the starter org with CloudTrail usage, and the EKS + IRSA federated scenario).
Vitest covers the API client and components; a Playwright smoke test and an axe
check run every view in a real browser in CI.

---

## Every technology, and why it was chosen

| Technology | What it is (plain words) | Why it is used here |
| --- | --- | --- |
| Python 3.11 | A readable, batteries-included programming language | Fast to write correct logic for the parsing, evaluation, scoring, and orchestration; huge ecosystem |
| pydantic v2 | A library that validates data against a defined shape | Turns messy external JSON into trustworthy typed objects and fails loudly on bad input |
| Rust + PyO3 + maturin | A fast compiled language, glued to Python | The wildcard/ARN matcher runs millions of times; Rust makes it several times faster while a Python twin keeps it optional and verifiable |
| Hypothesis | A property-based testing library | Proves general rules (for example, the Rust and Python matchers never disagree; adding a Deny never increases access) rather than a few hand-picked cases |
| graphology model (CSR-style adjacency) | A way to store a network of nodes and edges efficiently | The analysis is fundamentally a graph problem; a compact adjacency keeps traversal fast |
| FastAPI | A modern Python web framework | Typed request and response models, automatic validation, async support, minimal boilerplate |
| SQLAlchemy 2.0 | A database toolkit for Python | One code path for SQLite locally and Postgres in production |
| SQLite / PostgreSQL | An embedded database / a production database | SQLite needs no setup for local use; Postgres scales for a real deployment |
| structlog + prometheus_client | Structured logging and metrics | Makes the service observable: latency, graph size, paths found, core versus fallback timing |
| Typer + Rich | Libraries for building a pretty command-line interface | A clean CLI (`trustmesh analyze`, `remediate`, `timeline`, `report`, `serve`) with readable tables |
| Terraform | Infrastructure-as-code | Describes a deliberately vulnerable sample organization that renders to fixtures without touching a real cloud |
| Docker + Helm | Container packaging and Kubernetes deployment | Lets the service run the same way on a laptop and a cluster |
| React 18 + Vite + TypeScript | A UI library, a fast build tool, and typed JavaScript | Component-based UI, instant dev feedback, and type safety across the frontend |
| Sigma.js + graphology (WebGL) | A graph-drawing engine | Renders large graphs smoothly on the GPU |
| react-three-fiber + three.js + drei | 3D rendering for the web | The 3D topology and attack-path views; lazy-loaded so the initial page stays light |
| react-router (HashRouter) | Client-side routing | Separates the landing page from the console and works from any static or offline host |
| Anthropic SDK (Claude) | An API for a large language model | Optional plain-language stakeholder summaries, strictly grounded and behind a flag |
| GitHub Actions | Continuous integration | Runs lint, type-check, tests, a benchmark, the SARIF policy gate, and accessibility and Lighthouse checks on every push |

---

## Key design decisions and the reasoning

- Deterministic over probabilistic. The same input always produces the same graph
  and the same findings. Security teams need results they can reproduce and audit,
  and determinism makes the scenario goldens double as regression tests.
- Offline-first. No credentials, no network, no telemetry by default. This makes
  the tool safe to run on sensitive configuration and trivial to demo.
- Two implementations of the hot path. Keeping a pure-Python reference next to the
  Rust core means the project always runs without a compiler, the two can be
  benchmarked head to head, and a property test guarantees they agree.
- Statement-driven graph construction. Generating only plausible edges from each
  principal's own statements (then confirming each with a full evaluate) is what
  turns an O(N squared) problem into something close to linear on real policies.
- Reverse BFS for sensitive access. Searching backward from each sensitive resource
  once, instead of forward from every source, is the other half of the scalability
  story.
- Honesty about the unknown. Unsupported condition operators and unprovable
  conditions become visible "conditional" edges, never silent passes or drops.
- Explainability as a first-class output. Provenance (the exact statements) is
  carried through every stage so findings and fixes are verifiable by a human.

---

## Limitations and known gaps

- Static analysis first. It reasons about what policies permit. CloudTrail, when
  you supply it, only reorders findings (used, unused, exercised); a path is
  flagged even if no one has ever used it (which is usually what you want), and
  controls enforced only at runtime are invisible to it.
- Partial per-cloud coverage. The AWS action catalogue is complete, but the
  escalation techniques, the condition operators, the Azure action set, and the GCP
  role-to-permission catalog are documented subsets.
  Anything unsupported is surfaced as unproven or left out of the catalog, so you are
  never misled, but you may need to extend a catalog for full coverage of a specific
  service.
- Multi-cloud, with AWS deepest. AWS IAM, Azure RBAC, GCP Cloud IAM, and
  Kubernetes RBAC each have a native evaluator and escalation detector; AWS
  additionally has cross-account and
  public modeling, the remediation what-if simulator over the IR, temporal
  snapshots, and the full web pipeline. Azure and GCP focus on the control plane and
  the primary escalation vectors and render through the shared report.
- The Python reachability enumeration is the reference implementation; its
  depth-first search is bounded by a maximum depth and a per-source cap, which on a
  pathologically dense graph can truncate before every path is enumerated. Real,
  sparse environments are unaffected, and the compiled core is the scale path.
- The web API requires API keys (hashed, per tenant) by default since 2.0, and
  the console signs in with a key rather than through single sign-on. It does not
  terminate TLS itself: put it behind an ingress or reverse proxy (ideally with
  mutual TLS) before exposing it to the internet.
- Of the published AWS escalation methods, a few are recognized in the catalog's
  escalation annotations but not yet turned into graph edges: creating or
  reverting a managed-policy version, adding a user to a privileged group, and
  taking over an existing function's code. See the roadmap below.
- The LLM summary, when enabled, depends on an external service and is explicitly
  labelled; the deterministic template is the default.

---

## Security and privacy posture

- By default the tool makes no outbound network connections and requires no cloud
  credentials.
- The web interface restricts cross-origin requests to localhost and never puts
  sensitive data in URLs.
- Live AWS ingestion, when used, is read-only and scoped to an account you control.
- The optional LLM feature is off by default, is clearly labelled when on, and is
  constrained to rephrasing already-computed facts (it cannot invent findings).

---

## Performance characteristics

- The native Rust matcher is roughly five times faster than the Python reference on
  bulk action matching, and full analysis is measurably faster with the native core
  than the pure-Python fallback (the scale benchmark charts both).
- Graph construction and reachability are close to linear on realistic, sparse
  policies, so a large synthetic environment analyzes in time that grows roughly
  with its size (see `benchmarks/`, which emits `matcher.png`, `scale.png`, and
  `whatif.png`).
- What-if is incremental. A remediation edit touches one policy, so the before/after
  comparison rebuilds only the edges that edit changes and reuses the baseline graph
  for everything else (`graph/incremental.py`), which is noticeably faster than a
  full re-analysis per candidate and is proved equivalent to it by a conformance
  test across every scenario and a generated environment. The remediation planner
  builds the baseline once and threads this incremental graph through its greedy
  search.
- Large graphs are tiled and summarized server-side (`graph/tiling.py`,
  `GET /environments/{id}/graph/tile`) and client-side: the escalation-relevant
  nodes and their neighborhood are kept and everything else is collapsed into
  grouped super-nodes, so the explorer never has to load the whole graph.
- The frontend keeps its initial bundle small by lazy-loading the 3D engine
  (three.js) only when a 3D view is opened, caps the particle background and pauses
  it when off-screen, and renders large graphs on the GPU.

---

## Testing strategy

- Unit tests for every evaluation rule, table-driven.
- Property-based tests (Hypothesis) for general invariants, including Rust versus
  Python matcher parity.
- Golden-file tests: each CTF scenario has expected paths and findings, so a change
  in behaviour is caught immediately.
- Type checking (mypy strict) and linting (ruff) on the whole package, plus
  TypeScript strict mode and a production build for the frontend.
- The full suite has 1,280 tests (1,275 pytest and Hypothesis, 5 Rust) at 100%
  line and branch coverage of the Python package, including an edge-case suite that
  runs empty and degenerate inputs through the whole pipeline, and a conformance test
  that proves incremental what-if matches a full rebuild. See
  `docs/frontend-contract.md` for the UI data contract and the memory note
  "TrustMesh verification commands" for the exact check suite.

---

## Production backend, security, and CI (current state)

Configuration is centralized in one validated ``Settings`` object (``config.py``)
read from ``TRUSTMESH_*`` environment variables, so every tunable has one documented
source. The HTTP API has edge protections in ``api/security.py`` (pure ASGI
middlewares):

- **API keys** (``api/keys.py``):
  - Keys are configured as SHA-256 digests (``sha256:<hex>:tenant``, generated by
    ``trustmesh keys generate``) and verified in constant time.
  - Logs and the audit trail show a non-secret key id.
  - A tenant can hold several keys, for rotation.
  - The service refuses to start without keys (``TRUSTMESH_REQUIRE_AUTH``, on by
    default since 2.0); ``--dev`` runs without keys on the loopback interface.
- **Rate limiting** (``api/ratelimit.py``):
  - Applied after authentication, per key id.
  - Failed authentications are throttled per client IP, so invented keys can
    neither be brute forced nor grow the limiter's memory.
  - The in-memory limiter is bounded by an LRU cap and sweeps idle buckets.
  - A Redis backend shares limits across replicas.
- **Body-size limit:** enforced on the streamed byte count, so chunked uploads
  cannot bypass it.
- **Environment size cap:** identities plus resources on submitted environments.
- **Audit trail:** every non-ops request is recorded in ``audit_events``
  (tenant, key id, route, status, environment, request id). It is readable per
  tenant at ``GET /audit``.

Every environment, run, and audit event is scoped to its tenant.

Background jobs (``worker/``) run in one of two ways, selected by
``TRUSTMESH_QUEUE_BACKEND``.

- **In-process** (default): a thread pool inside the API process.
- **Redis**: a Redis stream with a consumer group, served by ``trustmesh worker``
  processes (``worker/queue.py``, ``worker/service.py``).

The Redis queue gives at-least-once delivery:

- workers heartbeat the jobs they hold;
- a dead worker's jobs are reclaimed after a visibility timeout;
- transient failures are retried with exponential backoff through a delayed
  sorted set;
- exhausted jobs go to a dead-letter stream.

Correctness under duplicate delivery comes from the database, not the queue.
``store/runs.py`` claims a run with a conditional update that increments its
attempt number in ``run_jobs``. Every later write is conditional on that attempt
still being current, so a duplicate or superseded attempt is dropped. Each
attempt runs in a spawned child process that is killed at the job timeout, and
that exits if its worker dies. A periodic reaper fails runs with no progress, so
clients polling ``GET /runs/{id}`` always reach a final state.

The service is built to be operated: ``api/middleware.py`` assigns a request id
(echoed as ``X-Request-ID`` and bound to the structured access logs), records HTTP
latency and in-flight Prometheus metrics by route template, and adds conservative
security headers; errors return RFC 7807 ``application/problem+json`` with the
request id; ``/healthz``, ``/readyz`` (which checks the database) and ``/version``
(build info and matcher backend) cover orchestration probes; the job pool is drained
on a graceful shutdown; and OpenTelemetry tracing (``obs/tracing.py``, the ``otel``
extra) exports OTLP when enabled. The database schema is managed with Alembic
migrations shipped inside the package (``trustmesh/migrations/``), and persistence
is SQLite or Postgres via ``TRUSTMESH_DATABASE_URL``. ``trustmesh db upgrade``
(``store/migrate.py``) applies them. It also adopts a database the service created
without migrations, by stamping the baseline revision first. On Postgres it holds an
advisory lock for the whole upgrade, so every pod can run it as an init container.

Ingestion can be real for all three clouds: ``trustmesh ingest aws`` reads a live
account's IAM read-only over boto3 (the ``aws`` extra, tested end to end against
moto), and ``trustmesh ingest azure --subscription`` / ``trustmesh ingest gcp
--project`` read a live subscription or project over the Azure and Google management
SDKs (the ``azure`` and ``gcp`` extras) behind an injectable reader seam, so the
transform is tested with fakes while the real path uses the SDKs read-only, scoped by
the caller's credentials. The frontend can upload an Azure or GCP export and render
it through the same console views via ``POST /clouds/{cloud}/report``. Expensive
graph and report builds run off the request path via ``POST /environments/{id}/jobs``.

Operators get a Grafana dashboard over the Prometheus metrics (``infra/grafana/``,
provisioned with the datasource and dashboard). It comes up with the compose stack
(``infra/docker``), which runs the production shape on one machine:

- Postgres and Redis;
- a one-shot migration;
- the API and a worker;
- Prometheus and Grafana.

A config-as-code test keeps the dashboard's queries in sync with the metrics the
service actually exports.

The container image (``infra/docker/Dockerfile``) is built from wheels in separate
stages. The runtime stage holds no compilers or installers, runs as UID 10001, and
works with a read-only root filesystem.

The Helm chart (``infra/helm``) deploys either a single API pod on SQLite or a scaled
shape (Postgres, the Redis queue, workers). The scaled shape can also have:

- an Ingress;
- autoscaling;
- disruption budgets;
- a ServiceMonitor;
- network policies.

The chart refuses values that cannot work and validates the rest against a schema.
``scripts/compose_smoke.py`` and ``scripts/helm_smoke.py`` exercise both
deployments end to end in CI (the chart in a kind cluster).

TrustMesh is packaged for PyPI as two distributions:

- ``trustmesh`` is pure Python. Its wheel also carries the migrations, the action
  catalog, a ``py.typed`` marker, and the built web console.
- ``trustmesh-core`` is the Rust matcher. It is built against the stable ABI
  (abi3), so one wheel per platform serves CPython 3.11 and later.

Users opt into the core with the ``native`` extra, and into everything with
``all``.

``trustmesh serve --ui`` serves the console at ``/ui/``. The page is marked so the
console calls its own server, and a strict Content-Security-Policy is possible
because the fonts are bundled.

``trustmesh doctor`` reports, without changing anything:

- the version, matcher backend, and installed extras;
- the settings and the database schema;
- Redis, API keys, and tracing;
- what the terminal can display, and which renderer `graph render` would use.

``trustmesh graph render`` (the ``tui`` extra) draws the graph in 3D in the terminal.
``trustmesh.render3d`` is a small software renderer on numpy:

- a seeded 3D force-directed layout, cached by graph structure, with a grid
  approximation for repulsion above 1,500 nodes;
- an orbit camera and a rasterizer with a depth buffer, anti-aliased edges colored
  by edge verb, shaded discs, and a pulse along attack paths;
- encoders for braille, half-block, and ASCII text cells, and for kitty, iTerm2,
  and Sixel images.

Detection reads environment hints, then asks the terminal: a kitty graphics query,
a cell-size query, and DA1, within 150 ms. Text output is the fallback everywhere,
and plain ASCII is used when output is not a terminal. For 500 identities at 160x50
cells, braille renders at about 43 frames per second.

Releases are tested from the built artifacts on Linux, Windows, and macOS before
they are published. Each GitHub Release asset carries a build-provenance
attestation. From 2.0, uploads to PyPI use trusted publishing.

The tool also ships into a pipeline: ``trustmesh check`` is a CI policy gate that
fails on new or high-severity escalation paths and emits SARIF
(``trustmesh.formats``); ``trustmesh monitor`` detects attack-surface drift and
alerts (console or webhook); and ``trustmesh validate`` cross-checks findings against
AWS Access Analyzer and last-accessed data.

CI runs lint, type-check, the full test suite, a benchmark smoke run (charts uploaded
as an artifact), a dependency audit (``pip-audit``) and a CycloneDX SBOM, the policy
gate (uploading its SARIF), an axe accessibility check, and a Lighthouse budget. A
``.pre-commit-config.yaml`` mirrors the linters locally.

## What could be added next

Most of the earlier list has shipped: live Azure, GCP and Kubernetes ingestion,
the console's Azure and GCP upload, the Grafana dashboard, and real GitHub pull
requests from ``remediate --open-pr``. What remains, in rough order of value:

- **AWS coverage:** turn the escalation methods the catalog already annotates into
  graph edges: ``iam:CreatePolicyVersion`` and ``iam:SetDefaultPolicyVersion``,
  ``iam:AddUserToGroup``, ``lambda:UpdateFunctionCode`` on an existing function,
  and ``ec2:AssociateIamInstanceProfile`` on a running instance.
- **Azure and GCP depth:** Azure deny assignments, Entra ID directory roles and
  app permissions, and PIM eligible assignments; GCP IAM Conditions, deny
  policies, and organization-policy constraints.
- **Kubernetes:** workload-to-node escapes (privileged pods, ``hostPath``,
  ``hostPID``) as edges, and admission policies (Pod Security, Kyverno,
  Gatekeeper) that block a path.
- **Scale:** cache built graphs between tile requests and runs of one snapshot,
  move path enumeration into the Rust core, and re-scan only what changed.
- **Product:** single sign-on (OIDC) for the console with read-only and admin
  roles inside a tenant, and a pre-commit hook for ``trustmesh iac``.

The README's "Roadmap" section is the maintained copy of this list.

---

## Where to read more

- `README.md` for the quick start and the measured results.
- `docs/architecture.md` for the component walkthrough and `docs/architecture.svg`
  for the diagram.
- `docs/evaluation-logic.md` for exactly which AWS semantics are supported.
- `docs/frontend-contract.md` for the UI data contract.
