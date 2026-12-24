# TrustMesh

[![CI](https://github.com/Bihan-Banerjee/TrustMesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Bihan-Banerjee/TrustMesh/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/trustmesh)](https://pypi.org/project/trustmesh/)

Graph-based cloud IAM privilege-escalation analyzer. TrustMesh ingests AWS IAM
configuration (with Azure RBAC, GCP IAM, Kubernetes RBAC, and Terraform or
CloudFormation), models identities and resources as a graph,
evaluates policy semantics correctly, and finds privilege-escalation paths: chains
of permissions that let a low-privilege identity reach a sensitive resource or
escalate to administrator. For every path it produces a risk score, a plain-language
explanation traced to the exact policy statements, and a remediation whose effect
it measures by re-running the analysis.

**Documentation:** [bihan-banerjee.github.io/TrustMesh](https://bihan-banerjee.github.io/TrustMesh/)
(guides, CLI and API reference). Upgrading from 1.x? Read the
[2.0 migration guide](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/docs/migration-2.0.md).

![TrustMesh landing](https://raw.githubusercontent.com/Bihan-Banerjee/TrustMesh/main/docs/screenshots/landing.png)

![Architecture](https://raw.githubusercontent.com/Bihan-Banerjee/TrustMesh/main/docs/architecture.svg)

## Highlights

<!-- --8<-- [start:highlights] -->

- **Correct policy evaluation.** Explicit-deny precedence, identity plus
  resource-based combination, permission boundaries, SCPs and RCPs per level of
  the organization, wildcard and
  `NotAction` expansion, and a full set of condition operators (string, ARN,
  numeric, IP/CIDR, date, `Null`, `IfExists`, and `ForAllValues`/`ForAnyValue`).
  Anything unsupported is surfaced as a conditional edge, never silently dropped.
- **Cross-account and external exposure.** Trust and resource policies that name
  another account's root or the public become real inbound edges and external
  nodes, so an outside account that can assume an in-account admin role, or a
  bucket exposed publicly, shows up as a finding. Trusts gated on
  `aws:PrincipalOrgID` resolve against per-principal org context.
- **Multi-cloud, really evaluated.** AWS IAM, Azure RBAC, and GCP Cloud IAM each
  have a native evaluator and escalation detector feeding one shared reachability,
  scoring, and narrative engine. Azure handles NotActions subtraction and scope
  inheritance (role-assignment-write to self-grant Owner, managed-identity run-as);
  GCP expands roles to permissions over a curated catalog plus custom roles and
  resource-hierarchy inheritance (impersonate a service account, actAs on new
  compute, create a service-account key, setIamPolicy to self-grant Owner, update a
  held custom role). Kubernetes RBAC joins them (create pods as a service account,
  exec, nodes/proxy, token requests, token secrets, impersonation, bind and
  escalate). All four produce the same scored, explained, SARIF-able findings, and
  a measured remediation.
- **One graph across clouds.** `analyze --federate` merges AWS, Kubernetes, GCP
  and Azure and bridges them through workload identity (EKS IRSA with the OIDC
  `sub` evaluated per service account, Pod Identity, aws-auth and access entries,
  GKE Workload Identity, AKS federated credentials), so a developer who can create
  a pod in one namespace and thereby reach an AWS admin role is one finding.
- **Native performance core.** The hot path (IAM action and ARN matching) is a Rust
  extension (`trustmesh_core`, PyO3) with a pure-Python reference behind the same
  interface. A property-based conformance test proves they never disagree, so the
  native build is always optional.
- **Real attack paths.** Reachability traversal plus a library of **16 published
  AWS escalation techniques** (the Rhino Security Labs catalog), service-trust-aware
  PassRole-plus-compute chains, and exploit-precondition analysis that weighs each
  path by how reachable it actually is.
- **Explainable and actionable.** Composite risk scoring (blast radius, target
  sensitivity, ease, external exposure) with an exploitability-weighted confidence
  score, a deterministic narrative and a `why` explainer for any request, a
  remediation simulator that proves the fix, and pull-request-ready remediation
  artifacts.
- **Scales.** Incremental what-if (a remediation edit rebuilds only the edges it
  changes, proved equivalent to a full rebuild), a server-side and client-side
  tiled/summarized graph for very large environments, and benchmarks that chart
  native-vs-Python and full-vs-incremental.
- **Real cloud reads.** Read-only live ingestion from actual accounts: AWS over
  boto3 (`trustmesh ingest aws`, covered by moto-backed tests), and Azure RBAC and
  GCP IAM over their management SDKs behind an injectable reader seam
  (`trustmesh ingest azure|gcp`), all scoped entirely by the credentials you provide.
  Nothing is simulated and no account is ever mutated.
- **Production-grade API.** FastAPI service with API-key auth and per-tenant
  isolation, per-key rate limiting, request-id correlation and structured access
  logs, Prometheus HTTP and pipeline metrics, RFC 7807 problem+json errors, liveness
  and readiness probes, Alembic migrations, async job processing, SQLite or Postgres
  persistence, optional OpenTelemetry tracing, Docker and a Helm chart.
- **Ships into your pipeline.** A `check` CI policy gate that fails a build on new
  or high-severity paths and emits SARIF for GitHub code scanning; continuous
  monitoring that alerts (console or webhook) when the attack surface drifts; and
  cross-validation against AWS Access Analyzer and last-accessed data.
- **Scheduled scans with real alerting.** Per-tenant cron schedules rescan an
  environment and send only new findings to Slack, Microsoft Teams, PagerDuty,
  Jira or an HMAC-signed webhook, deduplicated per fingerprint, with integration
  secrets encrypted at rest and no cloud credentials stored.
- **Exports and compliance mapping.** `trustmesh export` writes OCSF Detection
  Findings, Security Hub ASFF (and imports them with `--push`), CSV, Markdown, a
  self-contained HTML report, JUnit XML and Splunk HEC events; every finding is
  related to CIS AWS Foundations 3.0 and NIST SP 800-53 Rev. 5 controls.
- **A demo you remember.** A React + WebGL frontend: a Sigma.js graph explorer with
  tiling, a react-three-fiber 3D attack-path view with a step-by-step replay, a
  command palette, grouped findings, a dashboard with a before/after remediation
  toggle, and a time-travel timeline of the attack surface.
<!-- --8<-- [end:highlights] -->

## Measured results

<!-- --8<-- [start:measured] -->

| Metric | Value |
| --- | --- |
| Native matcher throughput vs. Python reference | ~4.9x |
| What-if: incremental rebuild vs. full re-analysis | ~2x faster |
| Full analysis scales roughly linearly in environment size | see `benchmarks/` |
| Escalation techniques modeled | 36: 16 AWS, 5 GCP, 2 Azure, 8 Kubernetes, 5 cross-cloud federation bridges |
| Remediation on the demo org | 6 escalation paths to 0 (100%) with 4 targeted edits |
| Tests | 1,280 (pytest + Hypothesis + Rust), 100% line and branch coverage |

Reproduce with `python benchmarks/run.py` (writes `matcher.png`, `scale.png`,
`whatif.png`) and `pwsh scripts/demo.ps1`.
<!-- --8<-- [end:measured] -->

## The UI

<!-- --8<-- [start:ui] -->

Generate the screenshots below with `node scripts/capture_screenshots.mjs`
(see [docs/screenshots/](https://github.com/Bihan-Banerjee/TrustMesh/tree/main/docs/screenshots)).

| 2D topology explorer | 3D topology (WebGL + bloom) |
| --- | --- |
| ![explorer](https://raw.githubusercontent.com/Bihan-Banerjee/TrustMesh/main/docs/screenshots/graph-explorer.png) | ![3d topology](https://raw.githubusercontent.com/Bihan-Banerjee/TrustMesh/main/docs/screenshots/topology-3d.png) |

| 3D attack path | Findings |
| --- | --- |
| ![3d path](https://raw.githubusercontent.com/Bihan-Banerjee/TrustMesh/main/docs/screenshots/attack-path-3d.png) | ![findings](https://raw.githubusercontent.com/Bihan-Banerjee/TrustMesh/main/docs/screenshots/findings.png) |

| Remediation dashboard | Timeline |
| --- | --- |
| ![dashboard](https://raw.githubusercontent.com/Bihan-Banerjee/TrustMesh/main/docs/screenshots/dashboard.png) | ![timeline](https://raw.githubusercontent.com/Bihan-Banerjee/TrustMesh/main/docs/screenshots/timeline.png) |

The console also has a command palette (`Ctrl`/`Cmd`+K), group-by-source/technique
clustering in the findings view, a step-by-step replay of any attack path in 3D,
a cloud export uploader (pick Azure or GCP, upload an export, and render it through
the same views via the API), and light/dark themes. A Grafana dashboard over the
Prometheus metrics ships in `infra/grafana/` and comes up with the compose stack
(Grafana on `:3000`, Prometheus on `:9090`; see "Deploying").

The console's other views:

- **Reach Queries:** "who can reach X" and "what can P reach", each hit with its
  shortest route and the statements that grant each hop. Queries can be saved per
  browser. With a live API the server answers; offline the same walk runs over
  the report graph in the browser.
- **Compliance:** the CIS AWS Foundations 3.0 and NIST SP 800-53 Rev. 5 controls
  each finding relates to, with links to the official sources. Click a related
  finding to open it.
- **CloudTrail usage overlay:** for a report built with `--usage`, a toggle in the
  graph explorer colors edges as exercised, used, unused or structural.
- **Clouds and bridges:** in a federated or multi-cloud report, nodes can be
  colored by cloud, and IRSA, Pod Identity, aws-auth and workload-identity bridge
  edges are highlighted.
- **Schedules & Alerts** and **Audit Log** (live API only): create, run, pause and
  delete scheduled scans, add and test Slack, Teams, PagerDuty, Jira and webhook
  integrations (secrets are write-only), and page through the tenant's audit
  trail.

Offline, the sample picker in the top bar switches between three bundled
reports: the starter org, the starter org with its CloudTrail sample applied, and
the EKS + IRSA federated scenario (`?sample=usage` or `?sample=federated`).
<!-- --8<-- [end:ui] -->

## Install

<!-- --8<-- [start:install] -->

TrustMesh needs Python 3.11 or newer and is on PyPI from 2.0 (1.x releases are
GitHub Releases only):

```bash
pip install "trustmesh[all]"                  # everything
pipx install "trustmesh[all]"                 # or as an isolated command
pip install trustmesh-*.whl trustmesh_core-*.whl   # 1.x: wheels from a GitHub Release
trustmesh doctor                              # what is installed and working
```

The container image is `ghcr.io/bihan-banerjee/trustmesh` and the Helm chart is
`oci://ghcr.io/bihan-banerjee/charts/trustmesh`, both signed with cosign; the
Deploying section covers them.

The `trustmesh` wheel is pure Python and runs anywhere. `trustmesh-core` (the
`native` extra) adds the Rust matcher; without it TrustMesh uses an identical
pure-Python implementation. Pick only the extras you need:

| Extra | Adds |
|---|---|
| `native` | the Rust matcher (several times faster on large environments) |
| `api` | `trustmesh serve`, the HTTP API and the bundled web console |
| `graph` | NetworkX graph export |
| `aws`, `azure`, `gcp`, `k8s` | read-only live ingestion from each cloud and from a Kubernetes cluster |
| `redis`, `prod` | the durable job queue, shared rate limits, Postgres drivers |
| `otel` | OpenTelemetry tracing |
| `llm` | the LLM-assisted stakeholder report |
| `tui` | `trustmesh graph render` and `trustmesh tui`: the 3D graph and the interactive terminal UI (numpy, Textual) |
| `github` | `trustmesh remediate --open-pr` and the sticky pull-request comment |
| `all` | all of the above |
| `docs` | builds this documentation site (not part of `all`) |
<!-- --8<-- [end:install] -->

## Quick start (from source)

<!-- --8<-- [start:quickstart] -->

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

Serve the API together with the web console:

```bash
trustmesh serve --dev --ui           # local: API and console on http://localhost:8000
```

`--ui` serves the console bundled in the release wheel at `/ui/`, already pointed
at the same server; it asks for an API key when the server needs one. `--dev`
runs without keys on the loopback interface only; anywhere else, configure keys
first (see "Authentication and edge protection"). In a source
checkout, build the bundle first with `python scripts/bundle_ui.py`, or run the
console's dev server instead:

```bash
trustmesh serve --dev                        # http://localhost:8000
cd frontend && npm install && npm run dev    # http://localhost:5173
```

The dev server loads a bundled sample by default (no backend needed); point it at
the API with `http://localhost:5173/?api=http://localhost:8000&env=starter-org`.
<!-- --8<-- [end:quickstart] -->

## CLI

<!-- --8<-- [start:cli] -->

```
trustmesh scenarios list | emit             # the built-in CTF scenario library
trustmesh analyze  <env.json> --explain     # find, score, and explain escalation paths
trustmesh explain  <env.json> <finding-id>  # full step-by-step provenance of one finding
trustmesh why      <env.json> <principal> <action> [resource]
                                            # is it allowed or denied, and which rule decides
trustmesh remediate <env.json> --diff       # recommend fixes and measure the effect
trustmesh remediate <env.json> --pr out/    # PR body + diff + patch, applied by nobody
trustmesh check    <env.json> [--baseline <prev.json>] [--fail-on critical] [--sarif out.sarif]
                                            # CI policy gate, exits non-zero on new/high findings
trustmesh monitor  <env.json> --against <prev.json> [--webhook URL]
                                            # alert on attack-surface drift
                                            # (check and monitor honor .trustmesh.yml suppressions)
trustmesh query who-can-reach <env.json> <arn|name>   # every principal that can reach it
trustmesh query what-can      <env.json> <arn|name>   # everything a principal can reach
trustmesh validate <env.json> --access-analyzer aa.json --last-accessed advisor.json
                                            # cross-check vs AWS's own signals
trustmesh azure    <export.json> [--explain] [--sarif out] [--fail-on critical]
                                            # analyze an Azure RBAC export
trustmesh gcp      <export.json> [--explain] [--sarif out] [--fail-on critical]
                                            # analyze a GCP IAM export
trustmesh ingest aws [--profile p] [--region r] [--resources] [--analyze] -o env.json
                                            # read a live AWS account (read-only)
trustmesh ingest aws-org [--role-name R] [--external-id X] [--include ou-*] [--exclude 1234*]
                         [--max-workers 8] [--resources] [--analyze] -o org.json
                                            # read a whole AWS Organization (read-only)
trustmesh ingest azure --subscription <id> [--analyze] [--sarif out] -o export.json
trustmesh ingest gcp   --project <id>      [--analyze] [--sarif out] -o export.json
                                            # read a live Azure/GCP account (read-only)
trustmesh timeline <scenario>               # attack-surface drift over time
trustmesh report   <env.json> [--llm]       # plain-language stakeholder report
trustmesh graph build <env.json> -o g.json
trustmesh graph render <env.json> [--path ID] [--spin] [--out frame.png|frame.txt]
                                            # the graph in 3D, in the terminal (tui extra)
trustmesh graph ascii <env.json>            # attack paths as a 2D diagram, safe in any log
trustmesh dashboard <env.json> [-f text|json|md]   # one-screen summary
trustmesh paths <env.json> [--id ID] [--severity S] [-f text|json|md]
                                            # each attack chain with its granting statements
trustmesh tui <env.json> | --api URL --env ID      # the interactive terminal UI (tui extra)
trustmesh serve [--dev] [--ui]              # the HTTP API (--dev: local, no keys; --ui: web console)
trustmesh doctor [--json] [--strict]        # what is installed, configured, and reachable
trustmesh keys generate --tenant <name>     # new API key + its hashed config entry
trustmesh keys hash --tenant <name> < key   # hashed entry for an existing key
trustmesh worker [--concurrency N] [--burst] # run queued jobs (needs TRUSTMESH_REDIS_URL)
trustmesh queue status | dead | requeue-dead # inspect and manage the job queue
trustmesh db upgrade | status [--check]      # migrate or inspect the database schema
```
<!-- --8<-- [end:cli] -->

### The graph in the terminal

<!-- --8<-- [start:terminal-graph] -->

`trustmesh graph render` draws the identity graph in 3D, with attack paths lit and
a pulse running along each one toward the admin it reaches:

```bash
pip install "trustmesh[tui]"
trustmesh graph render scenarios/starter-org/environment.json          # one frame
trustmesh graph render env.json --path tm-3cbebcdd71 --spin             # one finding, rotating
trustmesh graph render env.json --out graph.png --size 1600x1000        # an image
```

It picks the best output the terminal supports: real pixels over the kitty
graphics protocol, iTerm2 inline images, or Sixel; otherwise braille, half-block,
or plain ASCII text cells, in truecolor, 256 colors, or none. Piped or logged
output is plain ASCII. `trustmesh doctor` shows the choice, and `--renderer`
overrides it.
<!-- --8<-- [end:terminal-graph] -->

### The AWS action catalog

<!-- --8<-- [start:catalog] -->

TrustMesh ships the full AWS action catalog (24k actions across 477 services,
with access levels, resource types, and condition keys), generated from AWS's
Service Authorization Reference.

```bash
trustmesh catalog info                       # which catalog is loaded, and its size
trustmesh catalog show "iam:Pass*"           # access level, resources, condition keys
trustmesh catalog update -o actions.json     # refresh from AWS, then:
TRUSTMESH_CATALOG=actions.json trustmesh analyze env.json
```

A condition on a key no service defines, such as the typo `aws:SorceIp`, is
reported as an "unknown condition key".

GCP predefined roles expand over a curated set of escalation-relevant roles by
default. To cover every predefined role, build a catalog from the IAM API with
your own read-only credentials (or from a saved `gcloud iam roles list
--format=json`):

```bash
trustmesh catalog gcp-roles -o gcp-roles.json            # live, needs google-auth
trustmesh catalog gcp-roles --from roles.json -o gcp-roles.json
TRUSTMESH_GCP_ROLES=gcp-roles.json trustmesh gcp export.json
```

Azure exports carry their role definitions in full, so Azure needs no catalog.
<!-- --8<-- [end:catalog] -->

### A whole AWS Organization

<!-- --8<-- [start:aws-org] -->

`trustmesh ingest aws-org` runs with credentials in the management account (or a
delegated administrator). It reads the OU tree and every SCP and RCP with where
it is attached, then assumes a read-only role in each member account and reads
it like `ingest aws` does. The result is one environment in which every account
carries its SCPs and RCPs per level, so a path that an SCP on an OU blocks is
not reported.

1. Deploy the scanner role to the member accounts with the StackSet template
   [`docs/permissions/aws-org-scanner-stackset.yaml`](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/docs/permissions/aws-org-scanner-stackset.yaml).
   Its permissions are exactly [`aws-readonly-scanner.json`](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/docs/permissions/aws-readonly-scanner.json),
   and only the principal you name can assume it (optionally with an external id).
2. Give the principal that runs the scan
   [`aws-org-reader.json`](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/docs/permissions/aws-org-reader.json).
3. Run it:

```bash
trustmesh ingest aws-org --role-name TrustMeshReadOnly --exclude "ou-*-sandbox*" -o org.json --analyze
```

`--include` and `--exclude` take account ids, account names, and OU ids or names
(globs allowed); an exclude wins. The external id can come from
`TRUSTMESH_EXTERNAL_ID` instead of the command line. An account that cannot be
read (no role, access denied) is reported and skipped; its SCPs are still
recorded. The command exits 1 only when no account could be read.
<!-- --8<-- [end:aws-org] -->

### Fingerprints and suppressions

<!-- --8<-- [start:suppressions] -->

Every finding has a `fingerprint`: a hash of the nodes, edge verbs, and techniques
on its path. It stays the same when a policy is reworded or a score changes, so
`check --baseline`, `monitor`, and SARIF (`partialFingerprints`) track a finding
across runs by it. The short `tm-...` id is still there for reading and typing.

Findings a team has accepted go in `.trustmesh.yml`. `check` and `monitor` read
it from the current directory (or `--suppressions FILE`; `--no-suppressions`
ignores it):

```yaml
version: 1
suppressions:
  - fingerprint: 0c1f9e2a7d3b4c5e6f708192a3b4c5d6   # one finding, from the report
    justification: Break-glass role, reviewed quarterly
    owner: platform-security
    expires: 2027-03-31
  - match:                                         # every finding a rule matches
      source: "arn:aws:iam::*:role/ci-*"
      technique: passrole-lambda
    justification: CI deploys Lambdas; tracked in SEC-142
    owner: ci-team
    expires: 2027-01-15
```

Every entry needs a justification, an owner, and an expiry date. A suppressed
finding never fails the gate, and SARIF marks it accepted with the reason. After
its expiry date a suppression stops applying, the findings come back, and `check`
says which rule expired. A rule of only wildcards is refused.
<!-- --8<-- [end:suppressions] -->

### Reachability queries

<!-- --8<-- [start:reach] -->

```bash
trustmesh query who-can-reach env.json acme-data-lake    # by name or full ARN
trustmesh query what-can env.json alice -f json
curl -H "X-API-Key: $KEY" "$API/environments/<id>/query/reach?target=<arn>"   # or ?source=
```

Each hit carries a shortest route with the statements that grant every step.
Admin-equivalent principals reach everything and are listed as such.
<!-- --8<-- [end:reach] -->

### Scanning Terraform and CloudFormation

<!-- --8<-- [start:iac] -->

```bash
terraform plan -out plan.out && terraform show -json plan.out > plan.json
trustmesh iac terraform plan.json --sarif iac.sarif
trustmesh iac terraform plan.json --baseline live.json   # fail only on new paths
trustmesh iac cfn template.yaml --account-id 111122223333
```

The code becomes an environment, merged over `--baseline` when given, and goes
through the same gate as `check` (`--fail-on`, suppressions, `--out`). Each
finding names the `file:line` of the resource that grants its first step, and
SARIF results carry that location. Values the plan cannot know (generated names,
`ImportValue`, unknown documents) are listed rather than guessed.
<!-- --8<-- [end:iac] -->

### GitHub Action and remediation pull requests

<!-- --8<-- [start:github-action] -->

```yaml
# .github/workflows/trustmesh.yml
permissions:
  contents: read
  security-events: write   # SARIF upload
  pull-requests: write     # the sticky comment
jobs:
  trustmesh:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: terraform init && terraform plan -out plan.out && terraform show -json plan.out > plan.json
      - uses: Bihan-Banerjee/TrustMesh@v2.0.2
        with:
          command: iac-terraform          # or check (environment JSON), iac-cfn
          target: plan.json
          baseline: live.json             # optional: fail only on new paths
          fail-on: high
```

The action uploads SARIF (findings annotate the Terraform lines), keeps one
comment on the pull request up to date, and writes the job summary. Its outputs
are `exit-code`, `sarif` and `summary`; set `output-dir` to keep the files in a
known folder, for example to upload them as an artifact.

To turn a remediation into a pull request (token from `GITHUB_TOKEN` or `GH_TOKEN`):

```bash
trustmesh iac terraform plan.json --policy-map policy-map.json   # policies kept in .json files
trustmesh remediate env.json --open-pr --repo acme/infra --policy-map policy-map.json --dry-run
trustmesh remediate env.json --open-pr --repo acme/infra --policy-map policy-map.json
```

The JSON patch and diff go under `.trustmesh/remediation/`, and mapped policy files
are patched in place. Re-running updates the same branch and pull request.
<!-- --8<-- [end:github-action] -->

### CloudTrail-aware prioritization

<!-- --8<-- [start:cloudtrail] -->

Read CloudTrail once into a usage index, then pass it to `analyze`, `check` or
`remediate`:

```bash
trustmesh ingest cloudtrail -f ./trail-logs/ --env env.json -o usage.json   # .json, .json.gz, lookup-events output
trustmesh ingest cloudtrail --s3 s3://org-trail/AWSLogs/111122223333/ -o usage.json
trustmesh ingest cloudtrail --lookup --days 30 -o usage.json                # management events only
trustmesh analyze env.json --usage usage.json
trustmesh remediate env.json --usage usage.json
```

Every edge is marked `exercised` (called against that target, such as an
`AssumeRole` of that role), `used` (called against some target), or `unused`. A
path is exercised when its hops happened in order, each within 24 hours of the
last, with every hop after an `AssumeRole` made from the session that call created.
Used paths score higher (an end-to-end exercised path closes 40% of the gap to
100), and remediation removes unused grants first, saying so in its rationale.
`--access-advisor` folds in IAM last-accessed data at service granularity. The
read-only permissions are in
[docs/permissions/aws-cloudtrail-reader.json](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/docs/permissions/aws-cloudtrail-reader.json).
<!-- --8<-- [end:cloudtrail] -->

### Kubernetes RBAC and cross-cloud federation

<!-- --8<-- [start:kubernetes] -->

Scan a cluster from a `kubectl` export, or read it live (read-only `list` calls,
the `k8s` extra). The live reader needs both `--kubeconfig` and `--context` and
never uses the current context, so it cannot scan the wrong cluster by accident:

```bash
kubectl get serviceaccounts,roles,clusterroles,rolebindings,clusterrolebindings,pods,configmaps -A -o json > cluster.json
trustmesh k8s cluster.json --explain --sarif k8s.sarif
trustmesh ingest k8s --kubeconfig ./staging.kubeconfig --context staging \
  --oidc-issuer https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE -o cluster.json
trustmesh analyze aws.json --federate cluster.json --federate gcp.json
```

Every user, group and service account is a node (`k8s:<cluster>:serviceaccount:<ns>/<name>`),
holding its own bindings plus those of its groups (`system:serviceaccounts`,
`system:serviceaccounts:<ns>`, `system:authenticated`, and the groups aws-auth
maps an IAM identity into). The edges are the RBAC escalation vectors: create a
pod or workload in a namespace (run as any of its service accounts), exec into a
running pod, `nodes/proxy`, `serviceaccounts/token`, reading a token secret or
creating one, `impersonate`, and `bind` or `escalate` on an admin ClusterRole,
all honoring namespaces and `resourceNames`. Admins are `*` on everything
cluster-wide, and `system:masters`. Secret data is never kept, and remediation
removes whole bindings.

`--federate` adds the cluster to the cloud graphs. The IRSA bridge evaluates
each IAM role's OIDC trust, through the same condition engine as everything
else, with each service account's `sub`: a trust without a `sub` condition admits
every service account, annotated or not, and an unknown condition key makes the
bridge conditional. A cluster export may carry a `cluster` object (`name`,
`oidc_issuer`, `arn`, `project`), `access_entries` and
`pod_identity_associations`; an Azure export may carry `federated_credentials`.
`POST /federate/report` returns the same report shape with a `cloud` on every
node, a `bridge` flag on bridge edges, and `crosses_boundary` on each finding.
[scenarios/eks-irsa-escalation](https://github.com/Bihan-Banerjee/TrustMesh/tree/main/scenarios/eks-irsa-escalation)
is a worked example.
<!-- --8<-- [end:kubernetes] -->

### Scheduled scans and alert integrations

<!-- --8<-- [start:schedules] -->

A schedule rescans a stored environment on a five-field cron expression (UTC, or
`@hourly`, `@daily`, `@weekly`, `@monthly`). The first run records a baseline;
every later run sends only the findings whose fingerprint is new to each of the
tenant's integrations. Each integration has a severity floor, and a ledger of
what it has received: a finding still open after `renotify_days` (default 7; 0
means never again) is sent once more.

```powershell
$env:TRUSTMESH_SECRET_KEY = (trustmesh integrations key)   # keep it in your secret store
$env:SLACK_HOOK = "https://hooks.slack.com/services/..."
trustmesh integrations add slack --name security --secret webhook_url=SLACK_HOOK --min-severity high
trustmesh schedule add --env acme-prod --cron "0 */6 * * *"
trustmesh schedule serve --interval 30        # or 'schedule run-due' from cron
```

| Kind | Settings (secret ones in bold) |
|---|---|
| `slack` | **`webhook_url`** (an incoming webhook; Block Kit message) |
| `teams` | **`webhook_url`** (a Workflows webhook; Adaptive Card) |
| `pagerduty` | **`routing_key`**, optional `url`; Events API v2, one event per path, `dedup_key` is the fingerprint |
| `jira` | `url`, `project`, **`api_token`**, optional `email` (Cloud, basic auth; without it a bearer token) and `issue_type`; one issue per path, labelled `trustmesh-<fingerprint>` |
| `webhook` | `url`, **`secret`**; JSON body signed as `X-TrustMesh-Signature: sha256=HMAC(secret, "<timestamp>.<body>")` with `X-TrustMesh-Timestamp` |

Secrets go in with `--secret KEY=ENVVAR`, so they never reach shell history, and
are stored encrypted (Fernet) with `TRUSTMESH_SECRET_KEY`. List several
comma-separated keys to rotate: the first encrypts, all decrypt, and
`trustmesh integrations rotate` re-encrypts everything with the first. Listings
mask secrets. Destinations must be `https` and may not point at loopback,
private, link-local or metadata addresses (checked again against the resolved
addresses before every delivery; redirects are not followed) unless
`TRUSTMESH_ALLOW_PRIVATE_WEBHOOKS=1` (a lab). `trustmesh integrations test ID`
sends a harmless sample alert.

A schedule's source is the stored document (`environment`, the default) or a
live read (`--source aws --profile --region`), which uses the scheduler's own
credentials and is refused unless `TRUSTMESH_SCHEDULE_LIVE_SOURCES=1`. No cloud
credentials are ever stored. Schedulers claim due runs atomically, so several
replicas are safe. The API has the same operations per tenant: `/schedules`
(CRUD and `POST /schedules/{id}/run`) and `/integrations` (create, list masked,
delete, `POST /integrations/{id}/test`). With Helm, set `scheduler.enabled`,
`secrets.existingSecret` and an external database.
<!-- --8<-- [end:schedules] -->

### Exports and compliance mapping

<!-- --8<-- [start:exports] -->

`trustmesh export` takes the same inputs as `analyze` (one export of any cloud,
or several for a federated graph), honors `.trustmesh.yml`, and writes one of:

| `--format` | What |
|---|---|
| `ocsf` | OCSF 1.3 Detection Finding events (class 2004), the fingerprint as `finding_info.uid`, ATT&CK tactic TA0004 |
| `asff` | AWS Security Hub findings (`--account-id`, `--region`); `--push` calls `BatchImportFindings` with your AWS credentials, 100 at a time, and re-imports update the same records |
| `csv` | one row per finding (cells that a spreadsheet would run as a formula are neutralized) |
| `md` | a Markdown summary for a ticket or a pull request |
| `html` | a self-contained report: no scripts, no external assets, every value escaped |
| `junit` | JUnit XML; findings at or above `--fail-on` are failing tests, suppressed ones are skipped |
| `splunk` | Splunk HEC events wrapping the OCSF finding; `--push --hec-url URL` sends them with the token from `TRUSTMESH_SPLUNK_HEC_TOKEN` |
| `sarif` | SARIF 2.1.0, as `check --sarif` writes |

```bash
trustmesh export scenarios/starter-org/environment.json --format html -o report.html
trustmesh export env.json --format asff --account-id 111122223333 --push
trustmesh compliance env.json --framework cis-aws-3.0
trustmesh compliance aws.json k8s.json --framework all --json
```

`trustmesh compliance` relates each finding to the controls of
`cis-aws-3.0` (AWS paths only) and `nist-800-53-r5`, by technique, finding kind,
external source, or a cross-cloud bridge. The mapping files
(`trustmesh/data/compliance/`) hold control IDs, short titles in TrustMesh's own
words, and a link to each official source; no benchmark text is included. "None
found" means TrustMesh found no related escalation path, not that a control is
met. The same mapping is in every report (`compliance`), in the HTML export, in
the terminal UI (key `0`), and at `GET /environments/{id}/compliance` and
`GET /environments/{id}/export?format=...`.
<!-- --8<-- [end:exports] -->

### The terminal UI

<!-- --8<-- [start:tui] -->

`trustmesh tui` has every view of the web console, in the terminal:

```bash
trustmesh tui scenarios/starter-org/environment.json
TRUSTMESH_API_KEY=... trustmesh tui --api https://trustmesh.example --env <id>
```

| Key | View | In the view |
|---|---|---|
| `1` | Dashboard | severity counts, top paths, sensitive access, remediation |
| `2` | Findings | `/` search, `s` severity filter, `Enter` open |
| `3` | Attack path | steps, granting statements, 3D replay; `[` `]` previous and next, `i` policies |
| `4` | 3D explorer | arrows or drag to orbit, `+` `-` zoom, `f` focus next path node, `/` find a node, `r` reset |
| `5` | Sensitive | who reaches PII, secrets, and other sensitive resources |
| `6` | Remediation | each edit with its policy diff; `b` before and after, `e` export `PR.md` and the edits |
| `7` | Timeline | left and right to scrub |
| `8` | Policies | every granting statement and the paths it enables |
| `9` | Query | who can reach a node, or what a principal can reach; `t` switches |
| `0` | Compliance | findings related to each CIS AWS and NIST 800-53 control; `t` switches framework |

`Ctrl+P` opens the command palette, `Ctrl+R` reloads, and `q` quits. In API mode
the key goes only in the `X-API-Key` header; pass it with `TRUSTMESH_API_KEY`
rather than `--api-key`, so it stays out of shell history.
<!-- --8<-- [end:tui] -->

## HTTP API

<!-- --8<-- [start:api] -->

```
POST /environments                         store an environment
GET  /environments                         list this tenant's environments
GET  /environments/{id}                    metadata
POST /environments/{id}/analyze            queue analysis, poll GET /runs/{id}
POST /environments/{id}/jobs               queue analyze|graph|report off the request path
GET  /environments/{id}/graph              the full graphology graph
GET  /environments/{id}/graph/tile         a bounded, summarized graph (focus/radius/limit)
GET  /environments/{id}/report             graph + findings + remediation bundle
POST /environments/{id}/remediate          build a remediation plan
POST /clouds/{azure|gcp|k8s}/report            analyze an uploaded Azure/GCP export
GET  /timelines/{scenario}                 attack-surface history
GET  /audit                                this tenant's audit trail (newest first)
GET  /metrics                              Prometheus metrics (HTTP + pipeline)
GET  /healthz  /readyz  /version           liveness, readiness (DB and queue), build info
```
<!-- --8<-- [end:api] -->

### Authentication and edge protection

<!-- --8<-- [start:auth] -->

Create a key per client with `trustmesh keys generate --tenant team-a`. Give the
printed key to the client, and put only the hashed entry in the service
configuration:

```
TRUSTMESH_API_KEYS=sha256:<hex>:team-a,sha256:<hex>:team-b
```

- **Presenting the key:** clients send it as `X-API-Key` or `Authorization: Bearer`.
  The key selects the tenant, and every environment, run, and audit event is scoped
  to that tenant.
- **Rotation:** a tenant may hold several keys at once. Add the new key, move
  clients over, then remove the old one.
- **No keys:** the server refuses to start. `trustmesh serve --dev` runs without
  keys on the loopback interface for local work, and `TRUSTMESH_REQUIRE_AUTH=false`
  runs it without keys behind a gateway that authenticates every request.
- **Plaintext keys** (`key:tenant`, accepted with a warning in 1.x) are refused
  since 2.0. Convert one without rotating it:
  `echo -n "$KEY" | trustmesh keys hash --tenant team-a`. See the
  [2.0 migration guide](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/docs/migration-2.0.md).
- **Rate limiting:**
  - applies per key, after authentication (`TRUSTMESH_RATE_LIMIT`,
    `TRUSTMESH_RATE_WINDOW`);
  - failed authentications are throttled per client IP
    (`TRUSTMESH_AUTH_FAILURE_LIMIT`), which blocks key guessing;
  - with several replicas, set `TRUSTMESH_RATE_LIMIT_BACKEND=redis` and
    `TRUSTMESH_REDIS_URL` (the `redis` extra) so limits are shared.
- **Body-size limit:** `TRUSTMESH_MAX_BODY_BYTES` covers declared and streamed
  (chunked) bodies.
- **Audit trail:** every non-ops request is written to an audit log
  (`TRUSTMESH_AUDIT_ENABLED`), readable per tenant at `GET /audit`.
- **Web console:** in live-API mode, the console asks for the key on the first 401
  and keeps it in the browser tab's session storage only.
<!-- --8<-- [end:auth] -->

### Background jobs

<!-- --8<-- [start:jobs] -->

`POST /environments/{id}/analyze` and `POST /environments/{id}/jobs` return a run
id at once; clients poll `GET /runs/{id}` until its `status` is `completed` or
`failed`. Each run also reports its job `kind` and `attempts`.

By default (`TRUSTMESH_QUEUE_BACKEND=inprocess`) jobs run on a thread pool inside
the API process. That needs nothing else, but a restart loses queued jobs, and
failures are not retried.

For production, queue jobs on Redis and run workers next to the API:

```
pip install "trustmesh[redis]"
TRUSTMESH_QUEUE_BACKEND=redis TRUSTMESH_REDIS_URL=redis://redis:6379/0 trustmesh serve
TRUSTMESH_REDIS_URL=redis://redis:6379/0 trustmesh worker --concurrency 4
```

The queue is a Redis stream read by a consumer group:

- **Durable.** Jobs survive API and worker restarts, and wait for a worker if
  none is running. Turn on Redis persistence (AOF) so they also survive a Redis
  restart.
- **Scalable.** Run as many workers as you need. Each job goes to one worker.
- **Crash-safe.** A worker heartbeats the jobs it runs. If it dies, another
  worker takes its jobs over after `TRUSTMESH_QUEUE_VISIBILITY_TIMEOUT` seconds.
- **Retried.** Transient failures (database unavailable, a crashed job process,
  a lost worker) are retried with exponential backoff, up to
  `TRUSTMESH_JOB_MAX_ATTEMPTS` attempts. Permanent errors such as a missing
  environment fail at once. Jobs that run out of attempts land in a dead-letter
  list: `trustmesh queue dead` shows them, `trustmesh queue requeue-dead` retries
  them.
- **Bounded.** Each attempt runs in a child process that is killed after
  `TRUSTMESH_JOB_TIMEOUT` seconds (`TRUSTMESH_WORKER_ISOLATION=process`).
- **Exactly one result.** Delivery is at-least-once, but every result is fenced
  by its attempt number. A duplicate or a late, superseded attempt can never
  overwrite the recorded outcome.
- **Graceful.** SIGTERM or Ctrl+C stops taking jobs and waits up to
  `TRUSTMESH_WORKER_SHUTDOWN_GRACE` seconds for running ones. Jobs still running
  after that are redelivered.
- **Never stuck.** Runs with no progress for `TRUSTMESH_RUN_STALE_AFTER` seconds
  (6 hours by default) are failed as abandoned, so polling always ends.

Watch the queue with `trustmesh queue status`, or scrape Prometheus:

- the API's `/metrics`;
- the worker's `--metrics-port`.

Both expose `trustmesh_job_queue{state}`, `trustmesh_jobs_total{kind,outcome}`,
and `trustmesh_job_duration_seconds`.
<!-- --8<-- [end:jobs] -->

### Other configuration

<!-- --8<-- [start:configuration] -->

Configuration is one typed `Settings` object read from `TRUSTMESH_*` environment
variables (`trustmesh/config.py`):

| Variable | What it controls |
|---|---|
| `TRUSTMESH_DATABASE_URL` | SQLite or Postgres |
| `TRUSTMESH_MAX_ENTITIES` | the largest environment accepted |
| `TRUSTMESH_OTEL_ENABLED` | tracing, with the standard `OTEL_EXPORTER_OTLP_ENDPOINT` |

Run `trustmesh db upgrade` after installing a new version. It works on a fresh
database, on one at an older revision, and on one the service created on its own
(which it adopts). Several processes may run it at once: on Postgres an advisory
lock serializes them. The service refuses to start against an outdated schema
rather than failing requests.
<!-- --8<-- [end:configuration] -->

## Deploying

### Container image

<!-- --8<-- [start:container] -->

One image runs the API (the default command) and the worker (`trustmesh worker`):

```
docker build -f infra/docker/Dockerfile -t trustmesh:local .
```

- **Built from wheels only.** Rust and pip stay in the build stages. The runtime
  has no compilers or package installers, and it applies pending Debian security
  updates.
- **Locked down.** It runs as UID 10001 and works with a read-only root
  filesystem (give it a writable `/tmp`), with every capability dropped.
- **Pinned and scanned.** Base images are pinned by digest. CI fails the build on
  any fixable HIGH or CRITICAL vulnerability (Trivy).
<!-- --8<-- [end:container] -->

### Docker Compose

<!-- --8<-- [start:compose] -->

`infra/docker/docker-compose.yml` runs the production shape on one machine:
Postgres, Redis, a one-shot migration, the API, a worker, Prometheus, and Grafana.
Every container gets the same hardening as in Kubernetes, and every port binds to
127.0.0.1.

1. Create an API key with `trustmesh keys generate --tenant local`. Keep the
   printed key.
2. Save the last line of the output (`TRUSTMESH_API_KEYS=...`) as
   `infra/docker/.env`, which git ignores.
3. Start the stack:

   ```
   docker compose -f infra/docker/docker-compose.yml up -d --build --wait
   ```

4. Open the web console at `http://127.0.0.1:8000/ui/` and enter the key when it
   asks, or call the API with `X-API-Key: <key>` on `http://127.0.0.1:8000`.
   Grafana is on `:3000` and Prometheus on `:9090`.

`python scripts/compose_smoke.py` runs the whole stack through an end-to-end check
and removes it afterwards.
<!-- --8<-- [end:compose] -->

### Kubernetes (Helm)

<!-- --8<-- [start:helm] -->

The chart in `infra/helm` has two shapes.

**Small (the default).** One API pod, SQLite on a persistent volume, and jobs run
inside the API pod:

```
helm install trustmesh infra/helm \
  --set "auth.apiKeys[0]=sha256:<hex>:team-a"
```

**Scaled.** Postgres, the Redis job queue, several API replicas, and worker pods:

```
helm install trustmesh infra/helm \
  --set "auth.apiKeys[0]=sha256:<hex>:team-a" \
  --set database.url=postgresql+psycopg://user:pass@postgres:5432/trustmesh \
  --set queue.backend=redis --set redis.enabled=true \
  --set api.replicaCount=3 --set worker.replicaCount=2
```

Set `api.ui.enabled=true` to serve the web console at `/ui/`. Use a managed Redis
instead with `queue.redisUrl`. Keep credentials out of values
files with `auth.existingSecret`, `database.existingSecret`, and
`queue.existingSecret`.

What the chart does for you:

- **Hardened pods.** Pods run non-root on a read-only root filesystem, with all
  capabilities dropped, the RuntimeDefault seccomp profile, and no service-account
  token.
- **Migrations.** Every API and worker pod runs `trustmesh db upgrade` in an init
  container. Concurrent pods are safe.
- **Probes.** Readiness uses `/readyz` (database and queue), liveness uses
  `/healthz`, and the worker's liveness uses its metrics endpoint. Workers get time
  to finish running jobs before Kubernetes stops them.
- **Secrets.** API keys, database URL, and Redis URL live in a Secret. Only hashed
  API keys are accepted. A generated Redis password is kept across upgrades.
- **Optional objects:**
  - an Ingress with TLS;
  - HorizontalPodAutoscalers and PodDisruptionBudgets;
  - a ServiceMonitor for the Prometheus Operator;
  - NetworkPolicies (only the release's own pods may reach Redis).
- **Refusals.** It refuses combinations that cannot work, and says what to change:
  - SQLite with several API replicas, or with workers;
  - the Redis queue without a Redis;
  - plaintext API keys;
  - required auth with no keys.

  A values schema also catches mistyped keys.
- **Client IPs behind an ingress.** Set `api.forwardedAllowIps` to your ingress
  controller's address range. Without it, every request seems to come from the
  ingress, and per-IP throttling of failed logins cannot tell clients apart.

`python scripts/helm_smoke.py --context <kind-or-k3d-context> --shape small|scaled`
installs the chart in a disposable cluster and checks it end to end. It refuses
any other context.

**Upgrading from the 1.2 chart:**

1. The Deployment's selector changed, and Kubernetes cannot change a selector in
   place. Run `kubectl delete deployment <release-name>` once, then `helm upgrade`.
2. The 1.2 values `replicaCount`, `service`, `resources`, and
   `env.TRUSTMESH_DATABASE_URL` still work but are deprecated. Move them to
   `api.replicaCount`, `api.service`, `api.resources`, and `database.url`.
3. API keys are now required (`auth.apiKeys`). For a throwaway cluster only, set
   `auth.requireAuth=false` instead.
<!-- --8<-- [end:helm] -->

## Layout

```
packages/core        Rust extension (PyO3): IAM action/ARN matching
packages/trustmesh   Python package
  config.py          centralized, validated settings (TRUSTMESH_* env)
  cli/               the Typer commands, one module per command group
  ir/ ingest/        canonical schema, fixtures, synthetic generator, live AWS (one account or a whole Organization), Azure, GCP, Kubernetes
  policy/ data/      evaluator, condition engine, the generated AWS action catalog, escalation annotations, matching seam
  graph/ reach/      graph builder, incremental rebuild, tiling, reachability, techniques, reach queries
  risk/ narrative/   scoring, confidence, preconditions, deterministic + LLM explanations
  remediate/         recommender, what-if simulator, diff + pull-request artifacts
  azure/ gcp/ k8s/   Azure RBAC, GCP IAM, and Kubernetes RBAC evaluation and escalation detection
  federate/          one graph across clouds: EKS IRSA and Pod Identity, aws-auth, GKE and AKS workload identity
  cloud/             multi-cloud report builder + measured cloud remediation
  iac/               Terraform plan and CloudFormation template scanning, with source locations
  usage/             CloudTrail ingestion: used, unused, and exercised edges
  validate/          Access Analyzer reconciliation, last-accessed analysis
  monitor/ schedule/ drift detection, scheduled scans, and the alert integrations
  formats/ compliance/   SARIF, OCSF, ASFF, CSV, Markdown, HTML, JUnit, Splunk HEC; CIS and NIST mappings
  github/            pull requests and the sticky PR comment over the GitHub REST API
  render3d/ tui/     terminal 3D rendering (layout, camera, rasterizer, encoders) and the Textual app
  snapshots/         temporal drift and the attack-surface timeline
  api/ worker/ store/ obs/   FastAPI (middleware, problem+json), the Redis job queue and worker, tenant-scoped persistence, metrics/logs/tracing
  migrations/        Alembic database migrations (shipped in the package; `trustmesh db upgrade`)
  ui_static/         the built web console, served by `trustmesh serve --ui`
frontend             React + Vite + Sigma.js + react-three-fiber
infra                Terraform vulnerable org, container image and compose stack, Helm chart, Grafana dashboard
scenarios            CTF scenarios with golden verified paths
benchmarks           scale, matcher, and what-if benchmarks
docs                 the MkDocs site: guides, CLI and API reference, architecture, evaluation logic
action.yml           the GitHub Action
```

## How it works

<!-- --8<-- [start:how-it-works] -->

For a complete, plain-language plus technical explanation of the whole project
(aim, scope, every technology and why, limitations, and roadmap), see
[docs/PROJECT.md](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/docs/PROJECT.md). See [docs/architecture.md](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/docs/architecture.md)
for the component walkthrough and [docs/evaluation-logic.md](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/docs/evaluation-logic.md)
for exactly which AWS policy semantics are supported. The reachability model treats
administrative access as terminal, follows control-gaining edges (assume, run-as,
mint-credential, rewrite-trust) to grow an attacker's controlled set, and flags a
path when it reaches an admin-equivalent identity or grants admin to a principal it
already controls. Every edge carries the statement ids that permitted it, which is
what makes the findings explainable and the remediations exact.
<!-- --8<-- [end:how-it-works] -->

## Project status

<!-- --8<-- [start:status] -->

TrustMesh 2.0 is the first stable series. As of 2.0.2:

- **Published:** `trustmesh` and `trustmesh-core` on PyPI (native wheels for
  Linux x86_64 and aarch64, musl Linux, macOS on Intel and Apple silicon, and
  Windows), the container image and Helm chart on GHCR, and GitHub Releases with
  an SBOM and build-provenance attestations.
- **Tested:** 1,280 tests (pytest, Hypothesis, and Rust), 100% line and
  branch coverage of the Python package, mypy strict, and ruff. Before each
  release, the built wheels are installed and run on Linux, macOS, and Windows
  with Python 3.11, 3.12, and 3.13, and CI runs the Compose stack and the Helm
  chart end to end on a kind cluster.
- **Stable interfaces:** the CLI, the report, SARIF, and export formats, the HTTP
  API, and the `TRUSTMESH_*` settings follow SemVer: anything breaking waits for
  3.0, behind a deprecation warning in 2.x first.
- **Known limits:** listed in
  [docs/PROJECT.md](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/docs/PROJECT.md#limitations-and-known-gaps).
<!-- --8<-- [end:status] -->

## Roadmap

<!-- --8<-- [start:roadmap] -->

Planned work, roughly in order of value. Nothing here is promised for a specific
release.

| Area | Next |
| --- | --- |
| AWS coverage | Turn the escalation methods the catalog already annotates into graph edges: `iam:CreatePolicyVersion` and `iam:SetDefaultPolicyVersion`, `iam:AddUserToGroup`, `lambda:UpdateFunctionCode` on an existing function, and `ec2:AssociateIamInstanceProfile` on a running instance. |
| Azure | Deny assignments, Entra ID directory roles and application permissions, and PIM eligible assignments. |
| GCP | IAM Conditions on bindings, deny policies, and organization-policy constraints. |
| Kubernetes | Workload-to-node escapes (privileged pods, `hostPath`, `hostPID`) as edges, and admission policies (Pod Security, Kyverno, Gatekeeper) that block a path. |
| Scale | Cache built graphs between tile requests and runs of one snapshot, move path enumeration into the Rust core, and re-scan only what changed. |
| Console and API | Single sign-on (OIDC) for the web console, with read-only and admin roles inside a tenant. |
| Shift left | A pre-commit hook for `trustmesh iac`, so a plan is checked before it is pushed. |
| Maintenance | Move the docs site off Material for MkDocs before its end of life (May 2027), to its successor Zensical. |

Ideas and requests are welcome as
[GitHub issues](https://github.com/Bihan-Banerjee/TrustMesh/issues).
<!-- --8<-- [end:roadmap] -->

## Releases, changelog, and security

- Every release, and what changed in it, is listed in [CHANGELOG.md](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/CHANGELOG.md).
- Versions follow SemVer and are published as
  [GitHub Releases](https://github.com/Bihan-Banerjee/TrustMesh/releases), with
  wheels for every platform, the sdists, the frontend bundle, an SBOM, and
  checksums. Every asset has a signed build-provenance attestation; check one with
  `gh attestation verify <file> --repo Bihan-Banerjee/TrustMesh`.
- From 2.0, releases are also published to PyPI by trusted publishing (no stored
  tokens), with PEP 740 attestations.
- To report a vulnerability, see [SECURITY.md](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/SECURITY.md). For the development
  setup and the full check suite, see [CONTRIBUTING.md](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/CONTRIBUTING.md).

## License

MIT. See [LICENSE](https://github.com/Bihan-Banerjee/TrustMesh/blob/main/LICENSE).
