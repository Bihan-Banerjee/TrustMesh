# Changelog

All notable changes to TrustMesh are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versioning policy:

- New features ship as minor releases, fixes as patch releases.
- Breaking changes are introduced as opt-in settings with deprecation warnings
  during a major series and only become defaults in the next major release. The
  1.x deprecations became the 2.0.0 defaults: see `docs/migration-2.0.md`.
- 1.x releases were published as GitHub Releases only. From 2.0.0, releases are
  published to PyPI, and the container image and Helm chart to GHCR.

Every pull request that changes `packages/` must add an entry under
`[Unreleased]` (enforced in CI; the `no-changelog` label opts out).

## [Unreleased]

### Fixed

- CI on `master` passes again. The Helm smoke test now expects the newest
  database migration rather than `0003_run_jobs`. The test for a malformed saved
  GCP response strips color codes before comparing, since macOS runners force
  color. And a new worker test covers a fetch whose reclaimed jobs fill every
  free slot, which the 100% coverage gate needs on Linux runners.

### Changed

- Documentation: the README has a "Project status" and a "Roadmap" section, also on the docs
  site as "Status and roadmap". The install section covers pipx, the GHCR image
  and the Helm chart. The extras table adds `k8s`, `github` and `docs`. The
  package layout lists every subpackage, and the measured results count all 36
  techniques across clouds.
- `docs/PROJECT.md`: the scope, limitations and "What could be added next"
  sections now match 2.0, including the AWS escalation methods that are
  annotated but not yet modeled as graph edges.

## [2.0.2] - 2026-12-24

The v2.0.1 tag never published either: its install test could not install
`trustmesh[all]`. 2.0.2 is the first PyPI release of the 2.x series and carries
everything listed under 2.0.1 and 2.0.0.

### Fixed

- The `gcp` extra (and so `all`) named a package that does not exist,
  `google-cloud-resourcemanager`, so `pip install "trustmesh[gcp]"` and
  `pip install "trustmesh[all]"` always failed. It now requires
  `google-cloud-resource-manager`, which provides
  `google.cloud.resourcemanager_v3`.

## [2.0.1] - 2026-12-24

The v2.0.0 tag never published: its release run failed in the test suite, so
nothing reached PyPI, GHCR or GitHub Releases.

### Fixed

- `trustmesh catalog update` and `trustmesh catalog gcp-roles` no longer
  wrap their summary or the `use it with: VAR=<path>` line when the output path
  is long, so the line can be copied as printed.
- The TUI snapshot tests clear `NO_COLOR`, so a shell that sets it no longer
  fails every comparison.

## [2.0.0] - 2026-12-24

The first release on PyPI. It carries everything in 2.0.0rc1, plus the results
of a full audit: every module is now tested to 100% of its statements and
branches, and the audit fixed the analysis bugs below. Some of them change
results: an environment can gain findings it was missing (cross-account trusts
of a specific role or user, `NotPrincipal`) or lose findings that were never
reachable (a trust policy Deny, groups named in a trust). Upgrade from 1.16
with `docs/migration-2.0.md`; from 2.0.0rc1 nothing needs to change.

### Fixed

- **Cross-account trust of a specific principal.** A trust policy that names a
  role or user in another account (not only that account's root) now gives that
  principal an inbound assume edge from an external node, so the cross-account
  path is found.
- **Deny statements in trust policies.** A Deny that covers the caller removes
  its assume edge; a Deny whose conditions might hold leaves the edge
  conditional with those conditions, as in a data perimeter. Before, trust
  policy Denies were ignored.
- **Groups named in a trust policy** no longer assume the role. IAM rejects a
  group as a principal, and `*` or an account root lets the group's members
  assume the role, not the group.
- **`NotPrincipal`** is evaluated in resource and trust policies.
- **Conditional Deny statements** in identity and resource policies now make the
  matching Allow conditional instead of being skipped. The federation bridges
  (IRSA, Pod Identity, Workload Identity) apply the same rule.
- **S3 object ARNs** (`arn:aws:s3:::bucket/key`) are evaluated against their
  bucket's policy and owning account.
- **Negated operators with `ForAnyValue:` and `ForAllValues:`** (for example
  `ForAnyValue:StringNotEquals` on `aws:TagKeys`) negate each request value
  before the set qualifier applies, as AWS does.
- Request context overrides replace a condition key in any spelling, since keys
  are case-insensitive.
- A bare 12-digit account ID as a principal is read as that account's root.
- IaC scanning reports values not known at plan time, and documents that are
  not JSON objects, as notes instead of dropping them silently.
- Live AWS ingestion reads each role's and user's permissions boundary and tags
  with `iam:GetRole` and `iam:GetUser`, and reads every page of KMS keys. The
  scanner policy and the StackSet template grant the two new actions.
- Live GCP ingestion reads service-account IAM policies through the IAM API
  (Resource Manager returned the project's policy), reads every page of service
  accounts and custom roles, requests custom roles with their permissions, and
  skips a service account deleted during the scan.
- GCP bindings scoped with the resource path form
  `projects/<p>/serviceAccounts/<email>` were treated as project-wide grants.
  The model, remediation and the GKE bridge now share one parser that reads
  every form.
- CloudTrail records with `null` `sessionContext`, `sessionIssuer` or
  `assumedRoleUser` no longer stop the ingest, and a LookupEvents entry that is
  not a JSON object is skipped.
- A worker whose analysis subprocess dies while sending its result retries the
  job instead of crashing.
- The LLM narrator leaves room for thinking (`max_tokens` 16000) and falls back
  to the template when the reply is cut off.
- `trustmesh doctor` no longer crashes on a database or Redis URL that has a
  password and a port that is not a number.
- The GitHub client treats an empty token as no token.
- The container image and the Helm chart start the API with
  `uvicorn trustmesh.api.app:create_app --factory`. The old
  `trustmesh.api:app` still works when uvicorn resolves it in a fresh process,
  but once anything imports the `trustmesh.api.app` module, Python rebinds that
  name to the module and the factory call fails.
- The terminal UI no longer crashes when the path view's animation timer fires
  while its canvas is not mounted (seen on Linux during start-up and exit).
- `scripts/gen_docs.py` works with Typer 0.28 and later, which no longer build
  Click types; the reference pages it writes are identical on both.

### Security

- `/readyz` no longer returns the database exception text, which can include
  host names and driver details. It reports the exception type and logs the
  rest.

### Removed

- `UsageIndex.extend` and `UsageIndex.by_principal`, which nothing used.

### Changed

- The coverage floor is 100% of statements and branches, with no
  `pragma: no cover` anywhere. Optional extras, the native core and platform
  branches are tested by hiding modules.
## [2.0.0rc1] - 2026-12-23

The first 2.0 release candidate, published to TestPyPI. 2.0 makes the
protections that were opt-in during 1.x the defaults and removes what 1.x
deprecated. Analysis results do not change. Upgrade from 1.16 and follow
`docs/migration-2.0.md`.

### Changed

- **The API refuses to start without API keys.** `TRUSTMESH_REQUIRE_AUTH` now
  defaults to `true`. `trustmesh serve --dev` still runs without keys on the
  loopback interface, and `TRUSTMESH_REQUIRE_AUTH=false` runs without keys behind
  a gateway that authenticates every request (logged as `api_open_mode`).
- `trustmesh doctor` reports missing API keys as a warning that says whether
  `trustmesh serve` will start.
- The release workflow tests the built wheels on Python 3.11, 3.12, and 3.13 on
  Linux, macOS, and Windows, and runs `trustmesh[all]` through `pipx run`.

### Added

- **Documentation site** (MkDocs Material, published to GitHub Pages): install,
  quick start, one guide per feature, deployment, the security model, and a CLI
  and API reference generated from the code (`scripts/gen_docs.py`). The guides
  include sections of the README, so the two never drift. A `docs` extra
  installs the toolchain, and CI fails on a broken link or a stale reference page.
- **2.0 migration guide** (`docs/migration-2.0.md`).
- **Container image and Helm chart on GHCR.** From 2.0.0 a release tag pushes
  `ghcr.io/<owner>/trustmesh:<version>` (and `latest` for a final release) with an
  SBOM and provenance, and the chart to `oci://ghcr.io/<owner>/charts/trustmesh`,
  both signed with cosign (keyless). The image is scanned before it is pushed.
- **GCP predefined-role catalog.** `trustmesh catalog gcp-roles` builds a catalog
  of every predefined role from the IAM API (`roles.list`, read-only, with your
  own Application Default Credentials) or from a saved response.
  `TRUSTMESH_GCP_ROLES` points the analyzer at it, so a predefined role outside
  the curated set expands to its real permissions instead of to nothing.

### Removed

- **Plaintext API keys.** `key:tenant` entries in `TRUSTMESH_API_KEYS`, and a
  plaintext `TRUSTMESH_API_KEY`, now stop the service at startup with an error
  that names the entry by key id only. Convert an entry without rotating it:
  `trustmesh keys hash --tenant <tenant>`.
- **Helm values from the 1.2 chart** (`replicaCount`, `service`, `resources`,
  `env.TRUSTMESH_DATABASE_URL`). The chart now fails the render and names the
  value to use instead.
- `Settings.api_key_map()`, `KeyRing.plaintext_count`, and
  `ApiKey.hashed_in_config` from the Python API.

### Fixed

- GCP: holding a predefined role that is outside the curated set no longer counts
  as holding a custom role, so `iam.roles.update` no longer reports a path through
  a role that cannot be updated. Only `projects/*/roles/*` and
  `organizations/*/roles/*` are custom.
- The changelog compare links now cover every release from 1.10.0 on.

## [1.16.1] - 2026-12-23

The `v1.16.0` tag has no GitHub Release: its release run failed while building
the web console. 1.16.1 carries everything in 1.16.0.

### Fixed

- The web console build failed on a test that used `Array.prototype.at`, which
  the ES2020 type library does not declare. Local checks had passed because
  TypeScript also loaded `@types` from a `node_modules` folder above the
  repository; `typeRoots` now limits it to the frontend's own, so local checks
  match CI.
- The dependency audit in CI failed on pytest (PYSEC-2026-1845). The suite now
  runs on pytest 9.0.3 or later. The TUI snapshot tests no longer use
  pytest-textual-snapshot, whose syrupy pin held pytest below 9; a small fixture
  in `tests/tui/snapshots.py` compares the same SVGs, and `--snapshot-update` still
  rewrites them.
- CI no longer installs the `bench` extra: matplotlib only draws optional
  benchmark charts, and its Pillow dependency has an advisory with no fixed
  release yet (CVE-2026-137940). The benchmark results JSON is still uploaded.

## [1.16.0] - 2026-12-22

### Added

- Web console views:
  - **Reach Queries**: who can reach a node and what a principal can reach, each
    hit with its shortest route and the granting statements, and saved queries
    per browser. With a live API the server answers
    (`/environments/{id}/query/reach`); offline the same breadth-first walk runs
    over the report graph in the browser and gives the same answers.
  - **Compliance**: the report's CIS AWS 3.0 and NIST SP 800-53 Rev. 5 mapping,
    with each control's related findings (click to open one) and the source link.
  - **Schedules & Alerts** (live API): list, create, run, pause and delete
    scheduled scans; add, test and delete Slack, Teams, PagerDuty, Jira and webhook
    integrations. Secret fields are password inputs, cleared once stored, and
    never shown back.
  - **Audit Log** (live API): the tenant's audit trail, paginated and filterable.
- Graph explorer: a CloudTrail usage overlay (exercised, used, unused and
  structural edges) for reports built with `--usage`; color nodes by type or by
  cloud, with Kubernetes service accounts and groups styled and cross-cloud bridge
  edges highlighted. Findings show an "exercised" badge when CloudTrail saw the
  whole path, and a "suppressed" marker.
- Offline samples: `usage.json` (starter org with
  `scenarios/starter-org/cloudtrail.json` applied) and `federated.json` (EKS +
  IRSA), chosen with `?sample=` or the picker in the top bar.
  `scripts/regen_bundles.py` writes every bundle, and a Python test fails when a
  bundle is stale.
- Tests: Vitest component tests (compliance, reach queries, schedules and
  integrations, audit log) and unit tests for the reach walk, graph styles,
  saved queries and the API client. A Playwright smoke test
  (`scripts/e2e-smoke.mjs`) covers the landing page, every view, the samples, the
  API-key dialog and the live-API screens against a mocked API. It runs in CI with
  the axe check, which now audits every console view.

### Changed

- The API client reports the problem+json `detail` of an error response and
  accepts `204 No Content`.
- Schedules and the audit log load on demand, outside the initial bundle.
- `PLAYWRIGHT_CHANNEL=chrome|msedge` lets the browser checks use an installed
  browser.

### Fixed

- Faint text on a selected table row now meets the WCAG AA contrast ratio.

## [1.15.0] - 2026-12-22

### Added

- `trustmesh export --format ocsf|asff|csv|md|html|junit|splunk|sarif`, for one
  export of any cloud or several analyzed as a federated graph, honoring
  `.trustmesh.yml`:
  - OCSF 1.3 Detection Finding (class 2004) events, with the fingerprint as
    `finding_info.uid`, ATT&CK tactic TA0004, the source and target as resources,
    and status `Suppressed` for accepted findings;
  - AWS Security Hub ASFF with stable ids (a re-import updates the record),
    mapped controls in `Compliance.RelatedRequirements` and workflow status
    `SUPPRESSED` for accepted findings; `--push` imports them with
    `BatchImportFindings` in batches of 100 and reports failed records;
  - CSV (formula cells neutralized), Markdown, a self-contained HTML report (no
    scripts or external assets, a restrictive Content-Security-Policy, every
    value escaped) and JUnit XML (`--fail-on`, suppressed findings skipped);
  - Splunk HEC events wrapping the OCSF finding; `--push --hec-url` sends them in
    batches with the token from `TRUSTMESH_SPLUNK_HEC_TOKEN`.
- Compliance mapping (`trustmesh.compliance`) to CIS AWS Foundations Benchmark
  3.0.0 (AWS paths only) and NIST SP 800-53 Rev. 5, by technique, finding kind,
  external source or cross-cloud bridge. The data files hold control IDs, short
  titles in TrustMesh's own words and a link to each source; no benchmark text.
  `trustmesh compliance --framework cis-aws-3.0|nist-800-53-r5|all [--json]`.
- Every report payload (AWS, cloud and federated) carries a `compliance` section;
  the HTML export includes it.
- API: `GET /environments/{id}/compliance?framework=` and
  `GET /environments/{id}/export?format=` (with `account_id`, `region` and
  `fail_on`), served as a download with the format's media type.
- Terminal UI: a Compliance view on key `0` (`t` switches framework). The tenth
  view takes `0`, and its tab label shows the key.

## [1.14.0] - 2026-12-22

### Added

- Scheduled scans (`trustmesh.schedule`). Per-tenant schedules with a five-field
  cron expression in UTC (names, ranges, steps, lists, and `@hourly`, `@daily`,
  `@weekly`, `@monthly`, `@yearly`) rescan a stored environment, or a live AWS
  read with the scheduler's own credentials when
  `TRUSTMESH_SCHEDULE_LIVE_SOURCES=1`. The first run records a baseline; later
  runs alert on new fingerprints only. Due runs are claimed atomically, so
  several schedulers can run side by side.
- Alert integrations (`trustmesh.monitor.integrations`): Slack (Block Kit),
  Microsoft Teams (Adaptive Card), PagerDuty Events API v2 (one event per path,
  the fingerprint as `dedup_key`), Jira (one issue per path, labelled by
  fingerprint, basic or bearer auth) and a generic webhook signed with HMAC-SHA256
  (`X-TrustMesh-Signature` over the timestamp and body, with
  `verify_signature` for receivers). Each has a severity floor and a delivery
  ledger: a fingerprint is not sent to the same integration again until
  `renotify_days` pass (0: never). A failing integration is recorded and does not
  stop the others.
- Integration secrets encrypted at rest with Fernet (`TRUSTMESH_SECRET_KEY`;
  comma-separated keys rotate, and `trustmesh integrations rotate` re-encrypts
  with the newest). Secrets are write-only: the API and CLI list them masked.
- `trustmesh schedule add|list|remove|run|run-due|serve` and
  `trustmesh integrations add|list|remove|test|rotate|key`. Secrets are passed
  as `--secret KEY=ENVVAR`, so the value is read from the environment.
- API: `GET|POST /schedules`, `GET|PATCH|DELETE /schedules/{id}`,
  `POST /schedules/{id}/run`, `GET|POST /integrations`,
  `DELETE /integrations/{id}` and `POST /integrations/{id}/test`, all scoped to
  the caller's tenant.
- Database migration `0004_schedules` (the `schedules`, `integrations` and
  `notifications` tables).
- Helm: an optional scheduler Deployment (`scheduler.enabled`, `interval`,
  `replicaCount`, `liveSources`) and `secrets.existingSecret` for the encryption
  key. The chart refuses a scheduler without an external database or the key
  Secret, and never takes the key as a value.

### Security

- Integration destinations must be `https` and may not resolve to loopback,
  private, link-local or cloud metadata addresses, checked when saved and again
  against the resolved addresses before every delivery, with redirects not
  followed (`TRUSTMESH_ALLOW_PRIVATE_WEBHOOKS=1` allows them in a lab), so a
  tenant cannot point the server at internal services.

### Changed

- The `api` extra now includes `cryptography`.

## [1.13.0] - 2026-12-22

### Added

- Kubernetes RBAC analysis (`trustmesh.k8s`, `trustmesh k8s EXPORT`). It reads a
  `kubectl get ... -A -o json` export. Users, groups and service accounts become
  graph nodes, and each subject holds its own bindings plus those of its groups,
  including the implicit service-account groups and the groups aws-auth maps an
  IAM identity into. The edges are eight escalation techniques:
  - creating a pod or workload controller, which runs as any service account in
    the namespace;
  - `pods/exec` into a running pod;
  - `nodes/proxy`;
  - `serviceaccounts/token`;
  - reading a token secret, or creating and reading one;
  - `impersonate`;
  - `bind` an admin ClusterRole;
  - `escalate`.

  Namespaces and `resourceNames` are honored. Admins are `*` on everything
  cluster-wide, plus `system:masters`. Secret data is never kept.
- `trustmesh ingest k8s --kubeconfig FILE --context NAME` reads a live cluster
  with read-only list calls (the new `k8s` extra). Both options are required, so
  the current context is never used by accident. `--token-secrets` lists token
  secrets by field selector and drops their data.
- `POST /clouds/k8s/report` and `build_cloud_report("k8s", ...)`. Remediation
  removes whole bindings.
- Cross-cloud federation (`trustmesh.federate`):
  - `trustmesh analyze ENV --federate FILE ...` merges AWS, Kubernetes, GCP and
    Azure exports, detecting each file's cloud from its shape.
  - Bridge edges join the graphs, and the findings show which paths cross a
    boundary. The bridges:
    - EKS IRSA. Each IAM role's OIDC trust is evaluated through the condition
      engine with every service account's `sub` and `aud`, so a trust with no
      `sub` condition admits every service account.
    - EKS Pod Identity.
    - aws-auth and access entries, where `AmazonEKSClusterAdminPolicy` counts as
      cluster admin.
    - IAM identities allowed `eks:CreateAccessEntry` and
      `eks:AssociateAccessPolicy` on the cluster.
    - GKE Workload Identity, through `roles/iam.workloadIdentityUser` for the
      pool member.
    - AKS federated credentials.
  - `POST /federate/report` returns the report shape with a `cloud` on every
    node, a `bridge` flag on bridge edges, and `crosses_boundary` on each
    finding.
- Narratives for Kubernetes and bridge steps, for example "create pods that run
  as service account apps/deployer" and "exchange the service-account token for
  role eks-app-deployer (EKS IRSA)".
- The `scenarios/eks-irsa-escalation` cross-cloud scenario with pinned goldens
  (`scripts/regen_goldens.py` regenerates them).

## [1.12.0] - 2026-12-22

### Added

- `trustmesh ingest cloudtrail` reads CloudTrail into a usage index (who called
  what, when, from which session). The sources are log files and directories (plain
  or gzipped, including `lookup-events` output and JSON Lines), `--s3
  s3://bucket/prefix`, and `--lookup --days N`. `--access-advisor` folds in IAM
  last-accessed data at service granularity, and `--env` keeps only calls by the
  environment's identities.
- `--usage usage.json` on `analyze`, `check` and `remediate`. Each edge is marked
  exercised, used or unused. A path is exercised when its hops happened in order,
  each within 24 hours of the last, with every hop after an `AssumeRole` made from
  the session that call created. Cross-account callers are attributed to their
  account root.
- Scoring boosts used paths: a path exercised end to end closes 40% of the gap
  between its static score and 100. With usage, findings carry a `usage` block
  (edge statuses, evidence, static score); without it, scores and output are
  unchanged.
- Remediation with usage removes unused grants first, and each rationale says
  whether the grant was used in the window.
- `build_report(..., usage=)` adds a `usage` attribute to every graph edge and a
  `usage` summary, for the UI.
- `docs/permissions/aws-cloudtrail-reader.json`: the read-only permissions for
  `--lookup` and `--s3`.

### Fixed

- Remediation rationales no longer lowercase the Sid and the policy ARN.

## [1.11.1] - 2026-12-22

### Added

- Action input `output-dir`: where the SARIF file and the summary are written.

### Fixed

- The GitHub Action's gate step stopped as soon as the gate failed, because
  GitHub runs bash steps with `-e`. The exit code and the paths were never
  recorded, so SARIF was not uploaded, no PR comment was posted, and the action's
  outputs were empty. The step now records the exit code, and the last step
  fails the job with it.
- SARIF upload was skipped even when a SARIF file was written: the condition used
  `hashFiles`, which only looks inside the workspace. It now checks the step's
  `sarif` output.
- Each run of the action now writes to its own folder, so a second gate in the
  same job no longer overwrites the first one's SARIF and summary.

## [1.11.0] - 2026-12-22

### Added

- **A GitHub Action** (`action.yml` at the repository root). It installs TrustMesh,
  runs `check`, `iac terraform` or `iac cfn`, uploads SARIF to code scanning, keeps
  one sticky comment on the pull request, writes the job summary, and fails on the
  configured severity. It honors `.trustmesh.yml` and `--baseline`. Inputs reach
  the shell only through environment variables, never through the script text.
- **`trustmesh remediate --open-pr --repo owner/name`** commits the remediation
  (JSON patch and diff under `.trustmesh/remediation/<env>/`) to a
  `trustmesh/remediate-<env>` branch in one commit and opens the pull request.
  Re-running moves the branch and updates the open pull request instead of
  opening another. `--dry-run` prints the API calls and sends no writes.
- `--policy-map FILE` patches policy JSON files in the checkout in place, so
  merging the pull request changes the real policy. `iac terraform --policy-map`
  writes the map from `file("....json")` references in `policy`,
  `assume_role_policy` and `content`.
- `trustmesh github comment SUMMARY --repo --pr` creates or updates the sticky
  comment, found by a hidden marker.
- `check` and `iac` take `--summary FILE`: the gate result as Markdown, with the
  severity counts, new-since-baseline paths, and `file:line` locations.
- A `github` extra (`httpx`). The token comes only from `GITHUB_TOKEN` or
  `GH_TOKEN`; it is sent in the `Authorization` header and never stored or
  printed. `GITHUB_API_URL` (or `--api-url`) points at GitHub Enterprise.
- CI runs the action from the checkout on every pull request
  (`.github/workflows/action.yml`), including a gate that must fail.

### Notes

- The GitHub API is mocked with `httpx.MockTransport` in tests, so no new test
  dependency is needed. Nothing in the test suite calls GitHub.

## [1.10.0] - 2026-12-16

### Added

- **Infrastructure-as-code scanning.** `trustmesh iac terraform PLAN.json` reads
  `terraform show -json` output: IAM roles, users, groups, managed and inline
  policies, attachments, group membership, S3 bucket policies, KMS key policies,
  and `aws_organizations_policy` SCPs and RCPs with their attachments. Values
  known only after apply (ARNs, ids) are resolved through the plan's
  configuration references, module outputs included; rendered
  `aws_iam_policy_document` data sources are rebuilt from their blocks.
- `trustmesh iac cfn TEMPLATE` reads CloudFormation in YAML (with `!Ref`,
  `!GetAtt`, `!Sub` and the other short tags) or JSON. `Ref`, `GetAtt`, `Sub`,
  `Join`, parameter defaults and pseudo parameters resolve to stable names and
  ARNs.
- Values that cannot be resolved (generated names, `ImportValue`, conditions,
  documents unknown at plan time, AWS managed policies TrustMesh does not model)
  are listed in the output and never guessed.
- `--baseline live.json` merges the code over a live snapshot, so attachments to
  existing roles and SCPs on existing OUs land in place, and the gate fails only
  on paths the change introduces.
- Source locations: each finding points at the Terraform `resource` block or
  CloudFormation logical id that grants its first step. Text output shows
  `file:line`; SARIF results carry a `physicalLocation`, so GitHub code scanning
  annotates the line.

### Changed

- `check` and the new `iac` commands share one gate implementation.

### Fixed

- The terminal UI's animation timer no longer fails when it fires while the
  screen is still mounting or shutting down.

### Notes

- Source lines come from a small locator over `.tf` files rather than a full HCL
  parser, so no new dependency is needed. Test fixtures are hand-written plans
  and templates; no Terraform binary or cloud account is used.

## [1.9.1] - 2026-12-16

### Fixed

- Type checking with mypy 2.5 and numpy 2.4, as CI installs them, which stopped
  the 1.9.0 release run before it built anything. Three annotations were fixed
  (the catalog loader and two terminal-renderer helpers); behavior is unchanged.
- A suppressions CLI test failed on CI's narrow terminals, where Rich wraps the
  error box through the message. The test now ignores box-drawing characters.

## [1.9.0] - 2026-12-16

### Added

- **The full AWS action catalog.** `trustmesh/data/actions.json` is now generated
  from AWS's Service Authorization Reference. It has 24,003 actions across 477
  services, each with its access level, resource types, and condition keys. The
  file format is version 2; the loader still reads version 1.
- `trustmesh catalog info|show|update`. `update -o FILE` fetches the reference.
  `TRUSTMESH_CATALOG=FILE` points TrustMesh at a catalog you refreshed.
- `scripts/build_catalog.py` (with `--check`), and a weekly `catalog refresh`
  workflow that opens a pull request with the catalog diff for review.
- An unproven condition on a key that no service defines is explained as
  "unknown condition key". It stays unproven, never asserted.
- A catalog benchmark: loading, and `NotAction` expansion over the whole catalog.

### Changed

- The curated escalation-relevant actions moved to
  `trustmesh/data/escalation_annotations.json`, so refreshing the catalog never
  changes technique matching by itself. A test checks that every curated action,
  and every action the engine names, exists in the catalog. All 161 do, with
  exact casing.
- `NotAction` and wildcard expansion now run over the full catalog instead of 161
  actions. The engine's results do not depend on this: the scenario goldens are
  unchanged.
- `ActionCatalog.knows()` is now a dictionary lookup instead of a scan.

## [1.8.0] - 2026-12-16

### Added

- **Organization-wide AWS ingestion**: `trustmesh ingest aws-org`.
  - Reads the organization tree, and every SCP and RCP with its attachments.
  - Assumes a read-only role in each member account (`--role-name`, optional
    `--external-id` or `TRUSTMESH_EXTERNAL_ID`) and ingests it like
    `ingest aws`. All accounts are merged into one environment.
  - `--include`/`--exclude` filters by account id or name and OU id or name.
  - Reads accounts in parallel (`--max-workers`) with adaptive retries.
  - An account that fails is reported and skipped, and the run continues.
- **SCPs per level of the organization.** `Account.scp_levels` holds the SCPs at
  each level (root, each OU, the account). The evaluator requires an allow at
  every level, and a deny anywhere wins. SCPs do not apply to the management
  account.
- **Resource control policies.** `PolicyKind.RCP` and `Account.rcp_levels`, applied
  with the same rules on the resource side for S3, STS, SQS, Secrets Manager and
  KMS.
- IR: `OrganizationalUnit`, `Environment.organizational_units`,
  `Account.ou_path`, `Account.is_management`.
- `docs/permissions/`: the least-privilege scanner policy, the organization
  reader policy, and a CloudFormation StackSet template for the scanner role.

### Changed

- An environment file that only has the flat `Account.scp_ids` is still read: it
  counts as one SCP level, exactly as before. Existing files and results are
  unchanged.
- An SCP level whose policies are all missing from the environment is skipped
  instead of denying everything.

## [1.7.0] - 2026-12-16

### Added

- **Stable finding fingerprints.** Each finding has a `fingerprint`, a hash of the
  nodes, edge verbs, and techniques on its path. Unlike the `tm-...` id, it does
  not change when a policy is reworded. It appears in the report, the API, SARIF
  `partialFingerprints` (`trustmesh/fingerprint/v1`), and drift alerts.
- **Suppressions in `.trustmesh.yml`** (or `--suppressions FILE`, YAML or JSON).
  An entry accepts one finding by fingerprint or id, or every finding a glob
  `match` covers (source, target, technique, kind). It must name a justification,
  an owner, and an expiry date.
  - `check` leaves suppressed findings out of the gate and lists them.
  - SARIF marks them `accepted` with the justification.
  - `monitor` raises no alert for them.
  - The report bundle marks them and counts them (`suppressed_count`), and
    `dashboard` shows the count.
  - Expired suppressions stop applying and are reported, as are rules that
    matched nothing. `--no-suppressions` ignores the file.
- **Reachability queries**: `trustmesh query who-can-reach <env> <node>` and
  `trustmesh query what-can <env> <node>` (by full ARN or a unique name;
  `--format text|json|md`), `GET /environments/{id}/query/reach?target=|source=`,
  and a Query view in the TUI (key `9`; works over the API too). Each hit carries
  a shortest route with the granting statements.

### Changed

- `check --baseline` and `monitor` now compare findings by fingerprint, so a
  reworded statement is no longer reported as a new path.
- The scenario goldens gained a `fingerprint` field on each finding (nothing else
  changed).
- `pyyaml` is now a core dependency (for `.trustmesh.yml`).

## [1.6.0] - 2026-12-16

### Added

- **`trustmesh tui`: an interactive terminal UI** with every web console view, from
  a local environment file or a running API (`--api URL --env ID`, with the key in
  `TRUSTMESH_API_KEY`). The views are: Dashboard, Findings (search with `/`,
  severity filter), Attack path (steps, granting policy statements, and a 3D
  replay), 3D explorer (orbit, zoom, focus, node search), Sensitive access,
  Remediation (before and after, policy diffs, export of `PR.md` and the edits),
  Timeline (scrub with the arrow keys), and Policies, plus a command palette
  (`Ctrl+P`). A test fails if the web console gains a view the TUI lacks.
- **Static views for terminals, pipes, and CI logs**, each with
  `--format text|json|md`:
  - `trustmesh dashboard`: severity counts, top paths, sensitive access, and the
    remediation before and after;
  - `trustmesh paths`: each attack chain as a tree with edge verbs and the
    statements that grant each step (`--id`, `--severity`);
  - `trustmesh graph ascii`: the attack paths as an aligned 2D diagram in plain
    ASCII.
- The `tui` extra now includes Textual; `dev` adds `pytest-textual-snapshot`.

## [1.5.3] - 2026-12-15

### Fixed

- **The Helm end-to-end smoke test reaches the API again.** 1.5.2 gave kubectl and
  helm separate flag lists, but the port-forward still spread the old single list,
  so it ran a broken command, exited at once, and the test timed out with
  "connection refused". A port-forward that exits now fails the test with its
  error instead of a timeout.

### Security

- **`scripts/helm_smoke.py` checks the context it will actually use.** Its
  disposable-cluster guard read `kubectl config current-context`, which ignores
  `--context`, so `--context <production>` passed the guard whenever the
  kubeconfig's default context was a disposable one. An explicit context is now
  checked itself. (A test script; not part of the package.)

## [1.5.2] - 2026-12-15

The 1.5.1 release run failed its tests, so 1.5.1 has no GitHub Release or PyPI
upload. 1.5.2 contains all of 1.5.1's fixes plus these.

### Fixed

- **A `graph render` test failed in CI.** Typer colors its error panels on GitHub
  Actions, and the color codes split the expected message. The CLI tests now
  compare text with color codes removed.
- **The Helm end-to-end smoke test passed the wrong flag to helm.** With
  `--context`, `scripts/helm_smoke.py` gave helm kubectl's `--context` flag;
  helm's is `--kube-context`. CI's kind test always uses `--context`, so it failed
  before installing anything.
- **A schema test failed on Windows runners.** The error names the database path,
  which is long there, and Rich wrapped the message in the middle of the expected
  text. The test now ignores line breaks.

## [1.5.1] - 2026-12-15

### Fixed

Found in an audit of `trustmesh graph render` frames across every scenario and
generated graphs of 100 to 1,000 identities.

- **The whole graph stays in view.** With attack paths highlighted, the camera
  zoomed onto the paths and could leave 90% of the graph outside the frame. It now
  fits the whole graph, always including path nodes, and leaves out only isolated
  nodes far from everything else, which would otherwise shrink the rest to a speck.
- **Small graphs are seen from the side.** Layouts are now rotated so their widest
  spread faces the camera. Before, a two-node path could be viewed end-on, with
  one node hiding the other and the edge invisible.
- **Large graphs use the node budget.** A graph over `--max-nodes` kept only the
  attack paths' immediate neighbors (16 of 1,000 identities, with a 600 budget).
  It now keeps the paths, then the graph around them, then the best-connected
  remaining nodes, up to the budget, and groups the rest.
- **`--spin` no longer leaves stray characters** from the previous frame where the
  next one is blank.
- **The far node of a small graph is not darkened.** Distance fog was scaled to
  the graph's own depth, so in a two-node graph the farther node always got the
  full fade. It is now scaled to the viewing distance.
- **Edges in images are thicker at larger sizes** (`--out frame.png`): about one
  pixel per 360, so lines no longer turn into hairlines at 1600x1000.
- **`--cols` and `--rows` are checked** (4 to 2000 cells). A negative value
  crashed with a traceback, and 0 was silently replaced by the terminal size.

Layouts cached by 1.5.0 are recomputed once, because the layout changed.

## [1.5.0] - 2026-12-15

### Added

- **`trustmesh graph render`: the identity graph in 3D, in the terminal.** Attack
  paths are drawn bright, with a pulse that runs from the starting principal to the
  admin it reaches; the rest of the graph is dimmed. Edge colors say what an edge
  lets an attacker do (assume, run as, pass a role, mint a credential, rewrite a
  policy, read data, membership), and a legend under the frame names them.
  - `--path tm-...` highlights one finding; `--spin` rotates the graph (stop with
    Ctrl+C, or `--frames N`); `--yaw`, `--pitch`, and `--zoom` aim the camera;
    `--labels path|all|none` picks which nodes are named.
  - `--out frame.png` writes an image (`--size 1280x800`) and `--out frame.txt` a
    text frame, for docs, tickets, and CI artifacts.
  - Graphs above `--max-nodes` (600 by default) are collapsed into grouped
    super-nodes, keeping every node on a highlighted path.
- **Six renderers, picked automatically** (`--renderer auto`, or name one):
  - pixel images over the kitty graphics protocol (kitty, WezTerm, Ghostty),
    iTerm2 inline images (iTerm2, WezTerm), and DEC Sixel (foot, mlterm, recent
    Windows Terminal);
  - text cells that work anywhere: braille (2x4 dots per cell), half blocks (two
    colored pixels per cell), and plain ASCII.
  - Detection reads environment hints, then asks the terminal (a kitty graphics
    query and a DA1 request, 150 ms at most). It honors `NO_COLOR`, uses
    truecolor, 256 colors, or none to match the terminal, and writes plain ASCII
    with no color when output is not a terminal. Windows consoles are not probed.
- **A rendering engine in `trustmesh.render3d`**, built on numpy alone:
  - a seeded 3D force-directed layout, exact up to 1,500 nodes and grid-approximated
    above, cached on disk by graph structure (`TRUSTMESH_CACHE_DIR`, or the user
    cache directory; `--no-cache` skips it);
  - an orbit camera with perspective, zoom, pan, focus, and fit;
  - a rasterizer with a depth buffer, anti-aliased edges (dashed when a grant is
    conditional), shaded node discs, distance fog, and labels;
  - its own PNG, kitty, iTerm2, and Sixel encoders (no image library).
- **The `tui` extra** (`pip install 'trustmesh[tui]'`), which adds numpy. `all`
  includes it. Without it, `graph render` says which extra to install and every
  other command works as before.
- **`trustmesh doctor` names the renderer** `graph render` would pick here, and why.
- **A rendering benchmark**: `benchmarks/run.py` times layout and frames for 500
  identities at 160x50 cells, and `benchmarks/compare.py` checks it against the
  baseline. On the reference machine: braille 43 fps, half blocks 70 fps, kitty
  25 fps, layout 2.0 s (cached afterwards).
- **The release install test** checks that a base install names the `tui` extra
  and that `[api,tui]` renders the starter scenario.

## [1.4.4] - 2026-12-13

### Fixed

- **The CLI works on a base install.** Before, `pip install trustmesh` without the
  `api` extra gave a CLI that crashed on startup (`No module named 'fastapi'`):
  importing `trustmesh.api` loaded the FastAPI app eagerly. The app now loads only
  when it is created. `version`, `doctor`, `analyze`, `keys`, and the other
  offline commands need no extras.
- **Missing-extra messages show the PyPI command**, for example
  `pip install 'trustmesh[api]'`, instead of the source-checkout
  `pip install -e '.[api]'`.
- **The release install test now also checks a base install** with no extras.

## [1.4.3] - 2026-12-13

### Fixed

- **The GitHub Release is created from a private repository.** GitHub stores
  build-provenance attestations only for public repositories, so the release job
  failed while the repository is private. It now skips the attestation step there,
  and attests again once the repository is public.
- **The TestPyPI dry run can be repeated.** Files already uploaded are skipped
  instead of failing the upload.

## [1.4.2] - 2026-12-13

### Fixed

- The macOS wheel builds and install tests never started, because GitHub retired
  the `macos-14` runner image. CI and the release workflow now use
  `macos-latest`.

## [1.4.1] - 2026-12-13

### Fixed

- A Helm chart test matched one Helm version's exact wording of a schema error
  and failed with the Helm in CI. It now accepts either wording. The chart is
  unchanged.

## [1.4.0] - 2026-12-13

Ready for PyPI: complete package metadata, a native core with one wheel per
platform, the web console inside the Python package, `trustmesh doctor`, and a
release pipeline that tests the built artifacts on every platform and can publish
with trusted publishing. 1.x releases stay on GitHub; PyPI starts with 2.0.0.
Nothing changes for existing installs unless you use the new options.

### Added

- **`trustmesh serve --ui`** (or `TRUSTMESH_UI=true`) serves the web console at
  `/ui/`, and `/` redirects there.
  - **No setup:** the console calls the server it came from, and opens the most
    recently stored environment. It asks for an API key when one is needed.
  - **Locked down:** static files need no key; API calls still do. The HTML is
    served under a strict Content-Security-Policy (same-origin only, no framing).
  - **Caching:** hashed assets are cached for a year.
  - **Where it is on:** release wheels and the container image include the
    console. The compose stack enables it; the Helm chart has `api.ui.enabled`
    (off by default).
- **`trustmesh doctor [--json] [--strict]`** reports:
  - the version, matcher backend, installed extras (read from the package
    metadata), and the bundled console;
  - whether the TRUSTMESH_* settings are valid;
  - the database schema (with a 3-second connect timeout);
  - Redis connectivity, API keys, and tracing;
  - what the terminal supports.

  It changes nothing: no database file is created and no migration runs. It
  exits 1 on a failure (with `--strict`, also on warnings), and hides passwords
  in URLs.
- **New extras:** `native` installs the Rust matcher (`trustmesh-core`); `all`
  installs every user-facing extra.
- **Release pipeline:**
  - Builds an abi3 `trustmesh-core` wheel for manylinux x86_64 and aarch64,
    musllinux x86_64, macOS x86_64 and arm64, and Windows x64, plus an sdist.
  - Installs the built wheels into clean virtualenvs on Linux, Windows, and
    macOS (Python 3.11 and 3.13) and exercises the CLI, `doctor`, and
    `serve --ui` before releasing.
  - Attaches a signed build-provenance attestation to every GitHub Release asset.
  - Publishes to TestPyPI or PyPI with trusted publishing (OIDC, no stored
    tokens) and PEP 740 attestations, through protected environments:
    - **TestPyPI:** pre-release tags, or a manual dry run:
      `gh workflow run release.yml --ref vX.Y.Z -f publish=testpypi`.
    - **PyPI:** final tags from 2.0.0 on only.

    See CONTRIBUTING for the one-time setup.
- **CI:**
  - Tests run on Python 3.11, 3.12, and 3.13.
  - The native core is built and the suite runs on Windows and macOS.
  - A packaging job builds, checks (`twine check --strict`,
    `check-wheel-contents`), and installs the distributions.
- **New scripts:** `scripts/bundle_ui.py` (build the console into the package) and
  `scripts/wheel_smoke.py` (the clean-virtualenv install test).

### Changed

- **The native core targets the stable ABI** (abi3, CPython 3.11 and later): one
  wheel per platform instead of one per Python version. Building it now needs
  Rust 1.85 or later (PyO3 0.30).
- **Package metadata is complete for PyPI:**
  - an SPDX license expression with the license file (PEP 639);
  - classifiers and project URLs;
  - a `py.typed` marker, so type checkers use TrustMesh's annotations;
  - `trustmesh-core` has its own README and license.
- **The `trustmesh` sdist** now contains only the package and its top-level
  documents. Before, it shipped the whole repository, frontend and infrastructure
  included.
- **The README renders on PyPI:**
  - its images and links are absolute;
  - it has an Install section with a table of the extras;
  - the summary bullets moved to `docs/resume-bullets.md`.
- **The web console bundles its fonts** (Inter and JetBrains Mono, OFL) instead
  of loading them from Google Fonts. It now works offline and makes no
  third-party requests. Its build uses relative asset paths, so it works at any
  URL path.
- **The container image** builds the console in a separate Node stage. The
  runtime stage still has no Node.

### Fixed

- A Redis integration test no longer fails on a busy machine. It used a 10 ms
  visibility timeout, so the worker could reclaim its own job.

### Upgrading

- **Nothing is required.**
- **To get the console:**
  - from a release wheel: `trustmesh serve --ui`;
  - in Docker: `TRUSTMESH_UI=true`;
  - in Helm: `api.ui.enabled=true`.
- **To check an installation:** run `trustmesh doctor`.

## [1.3.0] - 2026-12-13

Deployment and supply chain: a hardened container image, a production Helm chart,
a production-shaped compose stack, packaged migrations, and a CI that fails on known
vulnerabilities. Application behavior is unchanged. Helm users upgrading from the
1.2 chart need one step first; see "Upgrading" below.

### Added

- **`trustmesh db upgrade`** and **`trustmesh db status [--check] [--json]`.**
  - **Upgrade** migrates the schema from any state: empty, at an older revision,
    or created by the service on its own. It adopts the last of these by stamping
    the baseline revision first.
  - **Concurrent runs are safe:** on Postgres an advisory lock lets one process
    migrate while the others wait and find nothing to do.
  - **Status** reports the current and latest revisions; `--check` exits 1 when
    the schema is behind.
- **A production Helm chart** with two shapes:
  - small (default): one API pod, SQLite on a PVC;
  - scaled: Postgres, the Redis queue, API replicas, and workers.

  What it includes:
  - **Workloads:** an API Deployment, a worker Deployment, and an optional
    single-node Redis with append-only persistence.
  - **Migrations:** every API and worker pod runs `trustmesh db upgrade` in an
    init container.
  - **Probes:** startup and liveness on `/healthz`, readiness on `/readyz`
    (database and queue), and the worker's liveness on its metrics endpoint.
  - **Hardened pods:** non-root, read-only root filesystem, all capabilities
    dropped, RuntimeDefault seccomp, and no service-account token.
  - **Secrets:** API keys, database URL, and Redis URL live in a Secret, or in
    Secrets you manage (`existingSecret`). Only hashed API keys are accepted, and
    a generated Redis password is kept across upgrades.
  - **Optional objects:** an Ingress with TLS, HorizontalPodAutoscalers,
    PodDisruptionBudgets, a ServiceMonitor (the existing `serviceMonitor.enabled`
    value now renders one), and NetworkPolicies.
  - **Behind an ingress:** `api.forwardedAllowIps` makes per-IP throttling see
    real client addresses.
  - **Rollouts:** pods roll on config or secret changes, and the SQLite PVC is
    kept on uninstall.
  - **A values schema** catches mistyped keys.
  - **Render-time refusals,** each saying what to change:
    - SQLite with several replicas or with workers;
    - the Redis queue without Redis;
    - plaintext keys;
    - required auth without keys;
    - a stale-run limit at or below the job timeout;
    - a worker termination grace period that would cut off running jobs.
- **A compose stack** (`infra/docker/docker-compose.yml`): Postgres, Redis with
  append-only persistence, a one-shot `migrate` service, the API, a worker,
  Prometheus (which now also scrapes worker metrics), and Grafana.
  - The API and worker run hardened, as in Kubernetes.
  - Every port binds to 127.0.0.1.
  - API keys are required, read from `infra/docker/.env`.
- **End-to-end deployment checks in CI:**
  - `scripts/compose_smoke.py` brings the compose stack up and checks the
    migration, readiness, auth, all three job kinds through the worker, UID 10001
    and a read-only root filesystem, worker metrics, and a graceful stop.
  - `scripts/helm_smoke.py` installs the chart in a kind cluster in both shapes,
    and checks the migration, the jobs, and an upgrade that keeps the Redis
    password. In the scaled shape it also checks that a pod outside the release
    cannot reach Redis. It refuses any context that is not a disposable `kind-*`
    or `k3d-trustmesh*` cluster.
- **Supply-chain CI:**
  - Container: hadolint, and a Trivy image scan that fails on fixable HIGH or
    CRITICAL findings and reports to code scanning.
  - Helm: `helm lint --strict`, kubeconform against Kubernetes 1.30, and chart
    unit tests.
  - Rust: `cargo audit`.
  - Workflows: actionlint.
  - Also new: a Postgres service in the integration job, CodeQL (Python,
    TypeScript, and workflows), and Dependabot for pip, npm, cargo, GitHub
    Actions, Docker, compose, and Terraform.

### Changed

- **The container image is rebuilt from scratch:**
  - The Rust core and every dependency are built as wheels in separate stages.
    The runtime installs wheels only, with no compilers, rustup, pip, or
    setuptools, and it applies pending Debian security updates.
  - Base images are pinned by digest.
  - It runs as UID 10001 under tini, so signals reach the worker's job
    processes.
  - It works with a read-only root filesystem, with data in `/data`.
  - It includes the `redis`, `otel`, and Postgres extras.
- **Migrations ship inside the package** (`trustmesh/migrations`), so
  `trustmesh db upgrade` works from a wheel or the image. `alembic.ini` points at
  them (`script_location = trustmesh:migrations`), so `alembic` still works from
  a checkout.
- **Every GitHub Action is pinned** to a full commit SHA. Checkouts no longer
  persist credentials, and workflows default to read-only permissions.
- **CI runs Node 24**; Node 20 reached end of life in April 2026. The web console
  declares its engine range (`^20.19.0 || >=22.12.0`).
- **Locked builds:**
  - `packages/core/Cargo.lock` and `infra/terraform/.terraform.lock.hcl` are now
    committed, with provider checksums for Linux, macOS, and Windows.
  - Rust builds use `--locked`, and Terraform init uses `-lockfile=readonly`.
- **Web console dependencies:**
  - Vite 5 to 8 (Rolldown);
  - `@vitejs/plugin-react` 4 to 6;
  - React Router 6 to 7 (now the `react-router` package).

  The routes and deep links behave as before.

### Deprecated

- **Helm values from the 1.2 chart** still work but are deprecated (removed in
  2.0); the install notes list any that are in use. Move them as follows:
  - `replicaCount` to `api.replicaCount`;
  - `service` to `api.service`;
  - `resources` to `api.resources`;
  - `env.TRUSTMESH_DATABASE_URL` to `database.url`.

### Fixed

- **The default Helm chart deployed a pod that could not start:** it set an
  empty `TRUSTMESH_DATABASE_URL`. Its readiness probe also used `/healthz`, so a
  pod with a broken database still received traffic.
- **Dependency audits were advisory:** `pip-audit` and SBOM generation ended in
  `|| true`, so a vulnerable dependency never failed CI.
- **The old Dockerfile compiled the core in an unused stage** and shipped a full
  Rust toolchain and build-essential in the runtime image.

### Security

- **PyO3 0.22 to 0.30** in the native core. This fixes RUSTSEC-2025-0020 (a buffer
  overflow in `PyString::from_object`) and RUSTSEC-2026-0177 (a missing `Sync`
  bound on closures). TrustMesh did not call either API, but every build pulled
  in the vulnerable versions.
- **Web console advisories cleared:** two high-severity (Vite dev-server file-access
  bypasses and a React Router open redirect) and two moderate (esbuild and
  `react-router-dom`). `npm audit` now reports none.
- **The container image has no fixable HIGH or CRITICAL vulnerabilities** at
  release time.

### Upgrading

- **Helm, from the 1.2 chart:**
  1. Run `kubectl delete deployment <release-name>` once before `helm upgrade`.
     The Deployment's label selector changed, and Kubernetes cannot change a
     selector in place. The Service keeps its name.
  2. Add hashed API keys (`auth.apiKeys`), or set `auth.requireAuth=false` on a
     throwaway cluster.
- **Databases:** no migration is needed. If you manage the schema yourself, run
  `trustmesh db upgrade`. It adopts databases that earlier versions created
  without Alembic.

## [1.2.0] - 2026-12-13

A durable job queue. The default (in-process jobs) is unchanged; the Redis queue
is opt-in with `TRUSTMESH_QUEUE_BACKEND=redis`.

### Added

- **Redis job queue** (`TRUSTMESH_QUEUE_BACKEND=redis`, the `redis` extra).
  - It is a Redis stream read by a consumer group, so jobs survive API and worker
    restarts and wait for a worker if none is running.
  - Delivery is at-least-once: each job goes to one worker, and a worker that
    stops heartbeating has its jobs taken over by another after
    `TRUSTMESH_QUEUE_VISIBILITY_TIMEOUT` seconds.
- **`trustmesh worker`** runs queued jobs.
  - `--concurrency` sets how many jobs run at once.
  - Each job runs in a child process that is killed at `TRUSTMESH_JOB_TIMEOUT`
    and exits if its worker dies. `TRUSTMESH_WORKER_ISOLATION=thread` is
    available where processes cannot be spawned.
  - SIGTERM, Ctrl+C, or Ctrl+Break stops it gracefully, waiting up to
    `TRUSTMESH_WORKER_SHUTDOWN_GRACE` seconds for running jobs. A second signal
    stops it at once.
  - `--burst` drains the queue and exits.
  - `--metrics-port` serves Prometheus metrics.
- **Retries.**
  - Transient failures are retried with exponential backoff and jitter, up to
    `TRUSTMESH_JOB_MAX_ATTEMPTS` attempts (`TRUSTMESH_JOB_RETRY_BACKOFF` is the
    first delay). Transient means the database was unavailable, a job process
    crashed, or a worker was lost.
  - Permanent errors fail at once, without retries.
  - Jobs that exhaust their attempts, including one that keeps crashing its
    worker, go to a dead-letter stream.
- **`trustmesh queue` commands:**
  - `status` shows waiting, in-flight, delayed, and dead jobs, plus live workers
    (`--json` for machine-readable output);
  - `dead` lists dead letters;
  - `requeue-dead [--run-id]` retries them with a fresh attempt count.
- **Attempt fencing.**
  - A new `run_jobs` table records each run's job kind, attempt count, owner, and
    timestamps. It is created automatically, and Alembic migration
    `0003_run_jobs` creates it too.
  - Every result is written only if its attempt is still the current one, so
    duplicate deliveries and late, superseded attempts can never overwrite the
    recorded outcome.
- **Stale-run reaper.** Queued or running runs with no progress for
  `TRUSTMESH_RUN_STALE_AFTER` seconds (default 6 hours) are failed as abandoned,
  so clients polling `GET /runs/{id}` always reach a final state. The reaper runs
  at API startup and periodically in workers; with the in-process runner, this
  clears runs orphaned by a restart.
- **Run details:** `GET /runs/{id}` also returns `kind` and `attempts`.
- **New metrics:**
  - `trustmesh_jobs_total{kind,outcome}`;
  - `trustmesh_job_duration_seconds{kind}`;
  - `trustmesh_job_queue{state}`;
  - `trustmesh_worker_jobs_in_flight`;
  - `trustmesh_queue_errors_total`;
  - `trustmesh_runs_reaped_total`.
- **New settings:**
  - `TRUSTMESH_QUEUE_BACKEND`, `TRUSTMESH_QUEUE_PREFIX`;
  - `TRUSTMESH_JOB_TIMEOUT`, `TRUSTMESH_JOB_MAX_ATTEMPTS`,
    `TRUSTMESH_JOB_RETRY_BACKOFF`;
  - `TRUSTMESH_QUEUE_VISIBILITY_TIMEOUT`;
  - `TRUSTMESH_WORKER_CONCURRENCY`, `TRUSTMESH_WORKER_ISOLATION`,
    `TRUSTMESH_WORKER_SHUTDOWN_GRACE`, `TRUSTMESH_WORKER_METRICS_PORT`;
  - `TRUSTMESH_RUN_STALE_AFTER`.

  These are validated: the Redis backend requires `TRUSTMESH_REDIS_URL`, and the
  stale-run limit must exceed the job timeout.
- **CI:** a `queue-integration` job runs the queue against a real Redis 7
  service. `scripts/queue_e2e.py` drives real `serve` and `worker` processes
  through jobs of every kind, worker metrics, a graceful stop, and a killed
  worker whose job another worker completes.

### Changed

- **Readiness and metrics.** `GET /readyz` also checks the job queue, and reports
  which backend is in use. `GET /metrics` includes queue depth when the Redis
  queue is configured.
- **Job dispatch is one claim, execute, finish lifecycle** for both runners.
  `run_job` now returns a `JobResult`; it returned None before.
- **The `prod` extra installs `redis`** instead of the unused `arq` (which pinned
  `redis<6`).

### Fixed

- **A failed enqueue no longer leaves a run queued forever.** When the job cannot
  be queued (Redis unreachable), the API now fails the run and answers 503 with
  `Retry-After`.
- **Runs orphaned by an API restart no longer stay `queued` or `running`
  forever** under the in-process runner. The reaper fails them.
- **In-process job crashes are logged.** An unexpected error in a thread-pool
  job used to be silently discarded.
- **A slow test is fast again.** The bounded rate-limiter test created one event
  loop per request (37 s on Windows); it now takes under a second.

## [1.1.0] - 2026-12-13

API security hardening. Nothing here breaks a 1.0 deployment: the stricter
behaviors are opt-in, and the old ones log deprecation warnings until 2.0.0.

### Added

- **Hashed API keys.**
  - `TRUSTMESH_API_KEYS` accepts `sha256:<hex>:<tenant>` entries, so the
    configuration and the process never hold a usable key.
  - Keys are verified by digest and confirmed with a constant-time comparison.
  - A tenant may hold several keys, which allows zero-downtime rotation.
- **Key ids:** a non-secret 12-character key id identifies each key in logs, the
  audit trail, and rate-limit buckets.
- **`trustmesh keys` commands:**
  - `trustmesh keys generate --tenant <name> [--count N]` creates random 256-bit
    keys and prints each once, with its hashed config entry.
  - `trustmesh keys hash --tenant <name>` hashes an existing key read from stdin,
    to migrate plaintext entries without rotating. It ignores the byte order
    mark that Windows PowerShell adds to piped input.
- **`TRUSTMESH_REQUIRE_AUTH=true`:** the service refuses to start when no API keys
  are configured, with a message explaining how to create one.
- **`trustmesh serve --dev`:** explicit local development mode. It allows running
  without keys and only binds to the loopback interface.
- **Audit trail.**
  - Every non-ops request is recorded: tenant, key id, method, route template,
    status, environment id, request id, client IP, and duration.
  - Rejected requests (401, 413, 429) are included. Failed authentications are
    filed under the reserved tenant `_unauthenticated`.
  - The trail is readable per tenant, newest first and paginated, at `GET /audit`.
  - Toggle it with `TRUSTMESH_AUDIT_ENABLED`.
  - Alembic migration `0002_audit_events` adds the table. It tolerates the table
    already having been created by a running service.
- **Shared rate limiting:** `TRUSTMESH_RATE_LIMIT_BACKEND=redis` with
  `TRUSTMESH_REDIS_URL` (the new `redis` extra) shares limits across replicas. If
  Redis is unreachable, requests are allowed and the error is counted (fail open).
- **New settings:**
  - `TRUSTMESH_AUTH_FAILURE_LIMIT` (failed authentications per IP per window);
  - `TRUSTMESH_RATE_LIMIT_MAX_BUCKETS` (memory bound of the in-process limiter).
- **New metrics:**
  - `trustmesh_auth_failures_total`;
  - `trustmesh_rate_limited_total{reason}`;
  - `trustmesh_rate_limit_backend_errors_total`;
  - `trustmesh_body_too_large_total`;
  - `trustmesh_audit_write_errors_total`.
- **Web console authentication.**
  - In live-API mode the console sends `X-API-Key` on every request.
  - On a 401 it opens an API key dialog. A "Set API key" command palette action
    opens it on demand.
  - The key is kept in the tab's `sessionStorage` only: never `localStorage`, never
    the URL.
  - 429 errors show the retry delay.
- **Frontend unit tests:** Vitest (jsdom) covers key storage, auth headers, and 401
  and 429 handling. They run in CI with a typecheck step.

### Changed

- **Authentication runs before rate limiting**, so limits apply per key rather than
  per IP for authenticated clients. Unauthenticated traffic in open mode is still
  limited per IP.
- **Security middlewares are now pure ASGI** instead of `BaseHTTPMiddleware`.
- **Error format:**
  - Edge rejections (401, 413, 429) now use the same RFC 7807
    `application/problem+json` body as every other error, including the request id.
  - 401 responses carry `WWW-Authenticate: Bearer`.
- **Routing errors use problem+json too.** The error handler is registered on
  Starlette's base `HTTPException`, so routing errors (404 and 405 for unknown
  routes) also return problem+json.
- **Access logs** include the tenant and key id.

### Deprecated

These are removed or become errors in 2.0.0:

- Running the API with no API keys. 1.x logs `api_open_mode_deprecated` at startup.
- Plaintext `key:tenant` entries in `TRUSTMESH_API_KEYS`, and a plaintext
  `TRUSTMESH_API_KEY`. 1.x logs `api_plaintext_keys_deprecated` with the key ids
  to migrate.

### Fixed

- **Chunked request bodies bypassed the body-size limit.** It only checked
  `Content-Length`. The limit now counts the streamed bytes.
- **Invented API keys grew rate-limiter memory without bound.** Every unknown key
  created its own bucket. Failed authentications now share one bucket per client
  IP, and the in-memory limiter is capped (least recently used buckets are
  evicted) and sweeps idle buckets.
- **The web console could not talk to an API with keys enabled.** It never sent a
  key.

### Security

- API keys are now compared in constant time, and online key guessing is
  throttled per client IP (default 20 failures per window, then 429).
- **Frontend dependency advisories:**
  - Updated the lockfile to `cross-spawn` 7.1.1 (critical, Windows command
    injection) and `source-map-js` 1.2.2 (high, denial of service).
  - Remaining advisories need major upgrades (Vite 5 to 6+, React Router 6 to
    7). They are scheduled with the supply-chain work in 1.3.0.

## [1.0.0] - 2026-12-13

First tagged release. It captures everything built up to this point.

### Added

#### Analysis engine (AWS)

- Canonical intermediate representation (`trustmesh.ir`) for environments, accounts,
  identities (users, roles, groups, federated and service principals), resources,
  and managed, inline, resource, trust, permission-boundary, and SCP policies.
- AWS policy evaluator with real semantics:
  - wildcards, `NotAction`, `NotResource`, and `NotPrincipal`;
  - explicit-deny precedence;
  - same-account versus cross-account allow rules;
  - permission boundaries and service control policies.
- Condition engine:
  - String, Numeric, Date, IP/CIDR, ARN, Bool, and Null operators;
  - the `IfExists` modifier and the `ForAllValues` and `ForAnyValue` qualifiers.

  Per-principal request context includes `aws:PrincipalAccount`,
  `aws:PrincipalArn`, and `aws:PrincipalOrgID`. A condition that cannot be proven
  becomes an "unproven" conditional edge and is never dropped.
- Identity-resource graph builder.
  - Control edges:
    - assume;
    - run-as, gated on the passed role actually trusting the launched compute
      service;
    - mint-credential;
    - rewrite-trust.
  - Cross-account and external principal nodes.
  - Every edge carries the statement ids that permitted it.
- Reachability and escalation-path detection across 16 published AWS techniques:
  - inline and managed policy attachment for users, roles, and groups;
  - access-key and login-profile creation or update;
  - trust-policy rewrite;
  - `sts:AssumeRole`;
  - `iam:PassRole` to Lambda, EC2, Glue, CloudFormation, and Data Pipeline.

  Admin-equivalent principals are treated as terminal.
- Sensitive-resource access analysis, using a reverse BFS per resource.
- Risk scoring, confidence scoring, and preconditions for every path.
- Deterministic plain-language explanations: `trustmesh explain` and `trustmesh why`.
- Optional LLM stakeholder report (`trustmesh report --llm`, the `llm` extra). It is
  grounded strictly in the deterministic findings and falls back to a template
  when no model is available.

#### Multi-cloud

- Azure RBAC evaluation (`trustmesh.azure`):
  - `NotActions` subtraction and scope inheritance;
  - role-assignment-write self-escalation;
  - managed-identity run-as.
- GCP Cloud IAM evaluation (`trustmesh.gcp`):
  - role-to-permission expansion over a curated catalog and custom roles;
  - resource-hierarchy inheritance;
  - escalation vectors: service-account impersonation, `actAs` on new compute,
    service-account key creation, self-grant through `setIamPolicy`, and updating a
    held custom role.
- Unified multi-cloud report (`trustmesh.cloud`, `POST /clouds/{azure|gcp}/report`)
  with a measured remediation that removes the enabling grants and re-scores.
- Demo exports: `scenarios/azure-rbac/export.json` and `scenarios/gcp-iam/export.json`.

#### Performance

- Rust/PyO3 native core (`trustmesh-core`) for bulk IAM action and ARN matching.
  It is about 4.9x faster than the pure-Python reference, and a property-based
  conformance test keeps the two in agreement.
- Graph tiling and summarization for large environments, plus incremental what-if
  re-analysis that is proven equivalent to a full rebuild.
- Benchmarks for the matcher, scale, and what-if (`benchmarks/run.py`).

#### Remediation and workflow

- Least-privilege remediation recommender and what-if simulator. On the demo
  environment it measures 6 escalation paths reduced to 0 with 4 targeted edits.
- Pull-request-ready remediation artifacts (`trustmesh remediate --pr`): a PR body,
  a machine-applicable JSON patch, and a policy diff. Nothing is ever applied
  automatically.
- CI policy gate (`trustmesh check`) with a baseline comparison, a `--fail-on`
  threshold, and SARIF 2.1.0 output for GitHub code scanning.
- Continuous attack-surface drift monitoring (`trustmesh monitor`) with console and
  webhook notifiers.
- Cross-validation against IAM Access Analyzer and last-accessed data
  (`trustmesh validate`).
- Temporal drift timeline and snapshots (`trustmesh timeline`).
- CTF scenario library with golden expected paths and findings: starter-org,
  trust-abuse, credential-theft, passrole-ec2, azure-rbac, and gcp-iam.
- Synthetic environment generator for testing at scale.

#### Ingestion

- Read-only live AWS ingestion (`trustmesh ingest aws`, the `aws` extra). It reads
  users, roles, groups, managed and inline policies, trust policies, permission
  boundaries, and tags, plus optional S3 and KMS resource policies. Tested with
  moto.
- Read-only live Azure and GCP ingestion (`trustmesh ingest azure|gcp`, the `azure`
  and `gcp` extras) behind an injectable reader seam.

#### Service

- FastAPI service (`trustmesh serve`) with:
  - environment CRUD, analyze, graph, graph tiles, report, remediate, cloud report,
    timelines, and runs;
  - `/healthz`, `/readyz`, `/version`, and `/metrics`.
- Edge protections:
  - API keys mapped to tenants, with per-tenant data isolation;
  - per-key rate limiting;
  - a request body-size limit;
  - security headers;
  - RFC 7807 problem+json errors;
  - request-id correlation.
- Asynchronous analysis jobs with an in-process runner.
- SQLAlchemy persistence (SQLite by default, Postgres through
  `TRUSTMESH_DATABASE_URL`) with Alembic migrations.
- Centralized, validated settings from `TRUSTMESH_*` environment variables.
- Observability:
  - structlog JSON logs;
  - Prometheus metrics, including HTTP latency by route template;
  - optional OpenTelemetry tracing (the `otel` extra).

#### Frontend

- React, Vite, and TypeScript console:
  - Sigma.js/graphology WebGL graph explorer with tiling;
  - react-three-fiber 3D attack-path replay and topology;
  - dashboard with a before/after remediation toggle;
  - grouped findings, policy inspector, and temporal drift timeline;
  - command palette, cloud export upload, saved views, and light and dark themes.
- Landing page using the "Sovereign Trust Fabric" design system.
- Runs offline from a bundled sample, or against the live API.

#### Infrastructure and CI

- Multi-stage Dockerfile (non-root runtime with a health check), a docker-compose
  stack with Postgres, Prometheus, and Grafana (with a provisioned dashboard), a
  Helm chart, and a Terraform "vulnerable org" for live testing.
- GitHub Actions CI:
  - Python: ruff, mypy (strict), pytest with Hypothesis;
  - Rust: fmt, clippy, test;
  - frontend build and Terraform validate;
  - SARIF policy gate, dependency audit, and a CycloneDX SBOM;
  - a benchmark smoke run.

#### Release engineering

- `CHANGELOG.md`, `SECURITY.md`, and `CONTRIBUTING.md`.
- A single-source version (`trustmesh.__version__`). A test keeps the native core,
  frontend, and Helm chart versions in step with it.
- Tag-triggered release workflow. It builds the sdist, the pure-Python wheel, the
  native-core wheels, the frontend bundle, and the SBOM, then creates a GitHub
  Release with notes taken from this changelog.
- CI check that requires a changelog entry for changes to `packages/`.
- Coverage floor and a benchmark regression check (`benchmarks/compare.py`).
- `.gitattributes` normalizes line endings to LF, so Windows checkouts do not add
  CRLF churn to diffs.

### Fixed

- The wheel failed to build with current hatchling, because `trustmesh/data/actions.json`
  was added twice (once by package discovery and once by a redundant
  `force-include`). The redundant entry is removed. The release workflow now
  builds the wheel and installs it into a clean virtual environment, so this cannot
  regress.
- `GET /version` and the `trustmesh_build_info` metric reported stale
  distribution metadata in an editable install, for example `0.0.0` after a version
  bump. They now always report `trustmesh.__version__`.
- A database created by an older schema (for example, a SQLite file from before
  tenant scoping) made every request fail with a 500 error
  (`no such column: environments.tenant`). The service now checks the schema at
  startup and refuses to start, naming the missing columns and the fix
  (`alembic upgrade head`). `trustmesh serve` prints the error and exits with
  code 1. Database URLs in the message never include the password.

### Security

- 1.0.0 is intended for local use or behind an authenticating gateway that
  terminates TLS. See `SECURITY.md` for the supported deployment posture.

[Unreleased]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v2.0.2...HEAD
[2.0.2]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v2.0.0rc1...v2.0.0
[2.0.0rc1]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.16.1...v2.0.0rc1
[1.16.1]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.16.0...v1.16.1
[1.16.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.15.0...v1.16.0
[1.15.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.11.1...v1.12.0
[1.11.1]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.9.1...v1.10.0
[1.9.1]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.5.3...v1.6.0
[1.5.3]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.5.2...v1.5.3
[1.5.2]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.5.1...v1.5.2
[1.5.1]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.4.4...v1.5.0
[1.4.4]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.4.3...v1.4.4
[1.4.3]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.4.2...v1.4.3
[1.4.2]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Bihan-Banerjee/TrustMesh/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Bihan-Banerjee/TrustMesh/releases/tag/v1.0.0
