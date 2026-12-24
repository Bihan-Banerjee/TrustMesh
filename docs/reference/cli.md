# CLI reference

Generated from the Typer app by `scripts/gen_docs.py`; run `trustmesh <command> --help` for the same text in the terminal.

## `trustmesh analyze`

Find, score, and explain privilege-escalation paths in an environment.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `--out`, `-o` | path | write the scored findings JSON to this path |
| `--explain` | flag | print the human-readable narrative for each finding |
| `--usage` | path | observed usage from 'trustmesh ingest cloudtrail'; paths whose edges were used rank higher, and unused grants are removed first |
| `--federate` | path | another export to analyze together with ENVIRONMENT, joined by workload identity (EKS IRSA, Pod Identity, aws-auth and access entries; GKE; AKS). Repeatable. The cloud of each file is detected from its shape. |

## `trustmesh azure`

Analyze an Azure RBAC export for privilege-escalation paths.

| Option | Kind | Description |
| --- | --- | --- |
| `export` | argument | path to an Azure RBAC export JSON (principals, roles, assignments) |
| `--out`, `-o` | path | write the scored findings JSON to this path |
| `--explain` | flag | print the narrative for each finding |
| `--sarif` | path | write a SARIF 2.1.0 report |
| `--fail-on` | str | exit non-zero on findings at or above this severity |

## `trustmesh catalog`

Inspect and refresh the AWS action catalog and the GCP role catalog.

Subcommands: `gcp-roles`, `info`, `show`, `update`.

### `trustmesh catalog gcp-roles`

Build a catalog of every GCP predefined role from the IAM API.

Live mode reads roles.list (view=FULL) with Application Default Credentials
(needs google-auth: pip install google-auth) and changes nothing. Point
TrustMesh at the file with TRUSTMESH_GCP_ROLES.

| Option | Kind | Description |
| --- | --- | --- |
| `--out`, `-o` | required | where to write the GCP role catalog (JSON) |
| `--from` | path | a saved roles.list response (gcloud iam roles list --format=json, or the API's JSON pages); without it, the IAM API is read live |

### `trustmesh catalog info`

Show which catalog is loaded and how large it is.

| Option | Kind | Description |
| --- | --- | --- |
| `--format`, `-f` | str | text or json |

### `trustmesh catalog show`

Show the access level, resource types, and condition keys of actions.

| Option | Kind | Description |
| --- | --- | --- |
| `pattern` | argument | an action, or a pattern such as iam:Pass* or s3:* |
| `--format`, `-f` | str | text or json |
| `--limit` | int range | rows to print in text mode |

### `trustmesh catalog update`

Fetch AWS's Service Authorization Reference and write a fresh catalog.

Only AWS's published reference is read. Point TrustMesh at the new file with
TRUSTMESH_CATALOG.

| Option | Kind | Description |
| --- | --- | --- |
| `--out`, `-o` | required | where to write the refreshed catalog (JSON) |
| `--workers` | int range | documents fetched at once |

## `trustmesh check`

CI gate: fail the build on new or high-severity escalation paths.

Findings an active suppression accepts (see ``.trustmesh.yml``) never fail the
gate; expired suppressions stop applying and are reported.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `--baseline` | path | a prior environment JSON; the gate then fails only on NEW paths |
| `--fail-on` | str | fail if any finding is at or above this severity (critical\|high\|medium\|low\|none) |
| `--summary` | path | write the result as Markdown (for a PR comment or job summary) |
| `--sarif` | path | write a SARIF 2.1.0 report to this path |
| `--suppressions` | path | suppressions file (default: .trustmesh.yml in this directory, if any) |
| `--no-suppressions` | flag | ignore every suppression |
| `--usage` | path | observed usage from 'trustmesh ingest cloudtrail'; paths whose edges were used rank higher, and unused grants are removed first |

## `trustmesh compliance`

Relate findings to compliance controls (no benchmark text; links to the source).

| Option | Kind | Description |
| --- | --- | --- |
| `inputs` | argument | an environment or cloud export (AWS, Azure, GCP, Kubernetes); several files are analyzed as one federated graph |
| `--framework` | str | cis-aws-3.0\|nist-800-53-r5\|all |
| `--out`, `-o` | path | write the mapping as JSON |
| `--json` | flag | print JSON instead of a table |
| `--suppressions` | path | suppressions file (default: .trustmesh.yml in this directory, if any) |
| `--no-suppressions` | flag | ignore every suppression |

## `trustmesh dashboard`

One screen: severity counts, top paths, sensitive access, remediation.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `--top` | int | how many top paths to list |
| `--format`, `-f` | str | text, json, or md |

## `trustmesh db`

Inspect and migrate the database schema.

Subcommands: `status`, `upgrade`.

### `trustmesh db status`

Show the schema revision and whether it is current.

| Option | Kind | Description |
| --- | --- | --- |
| `--url` | str | database URL (default: TRUSTMESH_DATABASE_URL) |
| `--check` | flag | exit 1 unless the schema is at the latest revision |
| `--json` | flag | machine-readable output |

### `trustmesh db upgrade`

Migrate the schema, adopting a database the service created on its own.

Safe to run from several processes at once: on Postgres an advisory lock lets
one of them migrate while the others wait, then find nothing to do.

| Option | Kind | Description |
| --- | --- | --- |
| `--revision` | str | target revision |
| `--url` | str | database URL (default: TRUSTMESH_DATABASE_URL) |
| `--verbose`, `-v` | flag | show each migration step as Alembic runs it |

## `trustmesh doctor`

Check the installation, configuration, connectivity, and terminal.

Reports the version, matcher backend, installed extras, the bundled web
console, the TRUSTMESH_* settings, the database schema, Redis, API keys,
tracing, and what the terminal can display. Changes nothing. Exits 1 if any
check fails (with --strict, also on warnings).

| Option | Kind | Description |
| --- | --- | --- |
| `--json` | flag | print the checks as JSON |
| `--strict` | flag | also exit 1 on warnings, not only on failures |

## `trustmesh explain`

Print the deterministic step-by-step narrative for one finding.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `finding_id` | argument (optional) | finding id from 'trustmesh analyze' (a prefix is enough); omit to list every finding id |

## `trustmesh export`

Export findings for a SIEM, Security Hub, a spreadsheet, CI, or a person.

| Option | Kind | Description |
| --- | --- | --- |
| `inputs` | argument | an environment or cloud export (AWS, Azure, GCP, Kubernetes); several files are analyzed as one federated graph |
| `--format`, `-f` | required | ocsf\|asff\|csv\|md\|html\|junit\|splunk\|sarif |
| `--out`, `-o` | path | write here instead of stdout |
| `--account-id` | str | ASFF: the Security Hub account (12 digits) |
| `--region` | str | ASFF: the Security Hub region |
| `--push` | flag | asff: BatchImportFindings into Security Hub with your AWS credentials; splunk: send to --hec-url with the token in TRUSTMESH_SPLUNK_HEC_TOKEN |
| `--profile` | str | ASFF --push: AWS profile |
| `--hec-url` | str | Splunk --push: the HEC base URL |
| `--hec-index` | str | Splunk: the target index |
| `--fail-on` | str | JUnit: lowest severity reported as a failing test |
| `--suppressions` | path | suppressions file (default: .trustmesh.yml in this directory, if any) |
| `--no-suppressions` | flag | ignore every suppression |

## `trustmesh gcp`

Analyze a GCP IAM export for privilege-escalation paths.

| Option | Kind | Description |
| --- | --- | --- |
| `export` | argument | path to a GCP IAM export JSON (bindings, optional roles/SAs) |
| `--out`, `-o` | path | write the scored findings JSON to this path |
| `--explain` | flag | print the narrative for each finding |
| `--sarif` | path | write a SARIF 2.1.0 report |
| `--fail-on` | str | exit non-zero on findings at or above this severity |

## `trustmesh github`

Work with GitHub pull requests.

Subcommands: `comment`.

### `trustmesh github comment`

Create or update the sticky TrustMesh comment on a pull request.

The token comes from GITHUB_TOKEN or GH_TOKEN.

| Option | Kind | Description |
| --- | --- | --- |
| `body` | argument | Markdown file, e.g. from `check --summary` |
| `--repo` | required | owner/name |
| `--pr` | required | pull request number |
| `--dry-run` | flag | print the API calls instead |
| `--api-url` | str | GitHub API URL (default: $GITHUB_API_URL or api.github.com) |

## `trustmesh graph`

Build and export the identity-resource graph.

Subcommands: `ascii`, `build`, `render`.

### `trustmesh graph ascii`

Attack paths as a 2D layered diagram in plain ASCII, safe in any log.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `--width` | int | cut lines at this many characters |
| `--format`, `-f` | str | text, json, or md |

### `trustmesh graph build`

Build the graph for an environment and print a summary.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `--out`, `-o` | path | write graphology JSON to this path |

### `trustmesh graph render`

Render the identity graph in 3D, in the terminal or to a file.

Attack paths are bright, with a pulse that travels from the starting principal
to the admin it reaches; everything else is dimmed. Edge colors say what an
edge lets an attacker do (see the legend under the frame).

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `--path`, `-p` | str | highlight one finding (its tm-... id); default: all |
| `--renderer`, `-r` | str | one of: auto, kitty, iterm, sixel, halfblock, braille, ascii |
| `--color` | str | one of: auto, truecolor, 256, none |
| `--cols` | int | width in cells (default: the terminal) |
| `--rows` | int | height in cells (default: the terminal) |
| `--spin` | flag | rotate the graph until Ctrl+C |
| `--frames` | int | with --spin, stop after this many frames |
| `--fps` | float | with --spin, frames per second |
| `--yaw` | float | camera angle around the graph, degrees |
| `--pitch` | float | camera tilt, degrees |
| `--zoom` | float | above 1 moves closer |
| `--labels` | str | one of: path, all, none |
| `--seed` | int | layout seed; the same seed, the same picture |
| `--max-nodes` | int | collapse larger graphs into grouped super-nodes |
| `--out`, `-o` | path | write one frame to a file: .png (an image) or .txt (text) |
| `--size` | str | with --out .png, the image size |
| `--cache`, `--no-cache` | flag | reuse cached layouts |

## `trustmesh iac`

Scan infrastructure as code for escalation paths before it is deployed.

Subcommands: `cfn`, `terraform`.

### `trustmesh iac cfn`

Scan a CloudFormation template and gate on the escalation paths it creates.

| Option | Kind | Description |
| --- | --- | --- |
| `template` | argument | a CloudFormation template (YAML or JSON) |
| `--region` | str | value of AWS::Region |
| `--account-id` | str | account the code deploys to (default: from the input or baseline) |
| `--baseline` | path | a live environment JSON (e.g. from `ingest aws`); the code is merged over it and only paths it introduces fail the gate |
| `--fail-on` | str | severity that fails the gate (critical\|high\|medium\|low\|none) |
| `--sarif` | path | write SARIF 2.1.0 with source locations |
| `--summary` | path | write the result as Markdown (for a PR comment or job summary) |
| `--out`, `-o` | path | write the resulting environment JSON |
| `--suppressions` | path | suppressions file (default: .trustmesh.yml) |
| `--no-suppressions` | flag | ignore every suppression |

### `trustmesh iac terraform`

Scan a Terraform plan (JSON) and gate on the escalation paths it creates.

| Option | Kind | Description |
| --- | --- | --- |
| `plan` | argument | `terraform show -json plan.out > plan.json` |
| `--source-dir` | path | the Terraform root module (default: the plan's directory) |
| `--account-id` | str | account the code deploys to (default: from the input or baseline) |
| `--baseline` | path | a live environment JSON (e.g. from `ingest aws`); the code is merged over it and only paths it introduces fail the gate |
| `--fail-on` | str | severity that fails the gate (critical\|high\|medium\|low\|none) |
| `--sarif` | path | write SARIF 2.1.0 with source locations |
| `--summary` | path | write the result as Markdown (for a PR comment or job summary) |
| `--out`, `-o` | path | write the resulting environment JSON |
| `--policy-map` | path | write the policies kept in their own JSON files (policy id -> path), for `remediate --open-pr --policy-map` to patch in place |
| `--suppressions` | path | suppressions file (default: .trustmesh.yml) |
| `--no-suppressions` | flag | ignore every suppression |

## `trustmesh ingest`

Read live cloud configuration into an environment.

Subcommands: `aws`, `aws-org`, `azure`, `cloudtrail`, `gcp`, `k8s`.

### `trustmesh ingest aws`

Read a live AWS account's IAM configuration (read-only) into an environment.

| Option | Kind | Description |
| --- | --- | --- |
| `--profile` | str | AWS profile to use |
| `--region` | str | AWS region |
| `--resources` | flag | also read S3 bucket and KMS key policies |
| `--out`, `-o` | path | write the ingested environment JSON to this path |
| `--analyze` | flag | analyze the account and print the findings summary |

### `trustmesh ingest aws-org`

Read a whole AWS Organization (read-only): the OU tree, SCPs and RCPs at every
level, and each member account through an assumed role.

| Option | Kind | Description |
| --- | --- | --- |
| `--profile` | str | AWS profile in the management account |
| `--region` | str | AWS region |
| `--role-name` | str | read-only role to assume in each member account |
| `--external-id` | str | external id the member roles require (or TRUSTMESH_EXTERNAL_ID) (env: `TRUSTMESH_EXTERNAL_ID`) |
| `--include` | str | only these accounts or OUs (id or name, globs allowed; repeatable) |
| `--exclude` | str | skip these accounts or OUs (id or name, globs; repeatable) |
| `--max-workers` | int range | accounts read at once |
| `--resources` | flag | also read S3 bucket and KMS key policies |
| `--out`, `-o` | path | write the merged environment JSON to this path |
| `--analyze` | flag | analyze the organization and print the findings summary |

### `trustmesh ingest azure`

Read a live Azure subscription's RBAC (read-only) into an export.

| Option | Kind | Description |
| --- | --- | --- |
| `--subscription` | required | Azure subscription id |
| `--out`, `-o` | path | write the export JSON |
| `--analyze` | flag | analyze after ingest |
| `--sarif` | path | write a SARIF report |
| `--fail-on` | str | gate severity |

### `trustmesh ingest cloudtrail`

Read CloudTrail into a usage index for --usage (read-only).

The index records who called what and when. ``analyze``, ``check`` and
``remediate`` take it with ``--usage``: paths whose edges were used rank higher,
paths exercised hop by hop (AssumeRole sessions followed in order) rank highest,
and remediation removes unused grants first.

| Option | Kind | Description |
| --- | --- | --- |
| `--file`, `-f` | path | CloudTrail log file or directory (.json, .json.gz, lookup-events output); repeatable |
| `--s3` | str | read the log objects under s3://bucket/prefix |
| `--lookup` | flag | read management events from the CloudTrail LookupEvents API |
| `--days` | int range | with --lookup: how far back |
| `--access-advisor` | path | also fold in an IAM service-last-accessed export (service granularity) |
| `--env` | path | keep only calls by this environment's identities, keyed by identity id |
| `--profile` | str | AWS profile, for --s3 and --lookup |
| `--region` | str | AWS region, for --s3 and --lookup |
| `--max-objects` | int range | with --s3: stop after this many log objects |
| `--out`, `-o` | path | where to write the usage index |

### `trustmesh ingest gcp`

Read a live GCP project's IAM (read-only) into an export.

| Option | Kind | Description |
| --- | --- | --- |
| `--project` | required | GCP project id |
| `--out`, `-o` | path | write the export JSON |
| `--analyze` | flag | analyze after ingest |
| `--sarif` | path | write a SARIF report |
| `--fail-on` | str | gate severity |

### `trustmesh ingest k8s`

Read a live cluster's RBAC (read-only list calls) into an export.

| Option | Kind | Description |
| --- | --- | --- |
| `--kubeconfig` | required | kubeconfig file to read (required; no default is used) |
| `--context` | required | context to scan (required; the current context is never used) |
| `--oidc-issuer` | str | the cluster's OIDC issuer URL, for IRSA federation |
| `--cluster-arn` | str | the EKS cluster ARN |
| `--token-secrets` | flag | also list service-account token secrets (metadata only; data is dropped) |
| `--out`, `-o` | path | write the export JSON |
| `--analyze` | flag | analyze after ingest |
| `--sarif` | path | write a SARIF report |
| `--fail-on` | str | gate severity |

## `trustmesh integrations`

Alert integrations (Slack, Teams, PagerDuty, Jira, signed webhook).

Subcommands: `add`, `key`, `list`, `remove`, `rotate`, `test`.

### `trustmesh integrations add`

Add an alert destination. Secrets are encrypted at rest.

| Option | Kind | Description |
| --- | --- | --- |
| `kind` | argument | slack\|teams\|pagerduty\|jira\|webhook |
| `--name` | required | a display name |
| `--set` | str | a non-secret setting KEY=VALUE (url, project, email, ...) |
| `--secret` | str | a secret setting KEY=ENVVAR, read from that environment variable (webhook_url, routing_key, api_token, secret) |
| `--min-severity` | str | lowest severity sent |
| `--renotify-days` | int range | re-send a still-open finding after N days (0: never) |
| `--tenant` | str | tenant that owns it (the API key's tenant) |
| `--db` | str | database URL (default: TRUSTMESH_DATABASE_URL) |

### `trustmesh integrations key`

Print a new Fernet key for TRUSTMESH_SECRET_KEY (put new keys first).

### `trustmesh integrations list`

List integrations (secrets masked).

| Option | Kind | Description |
| --- | --- | --- |
| `--tenant` | str | only this tenant (default: all) |
| `--db` | str | database URL (default: TRUSTMESH_DATABASE_URL) |

### `trustmesh integrations remove`

Delete an integration.

| Option | Kind | Description |
| --- | --- | --- |
| `integration_id` | argument | integration id |
| `--tenant` | str | tenant that owns it (the API key's tenant) |
| `--db` | str | database URL (default: TRUSTMESH_DATABASE_URL) |

### `trustmesh integrations rotate`

Re-encrypt every stored secret with the first key in TRUSTMESH_SECRET_KEY.

| Option | Kind | Description |
| --- | --- | --- |
| `--db` | str | database URL (default: TRUSTMESH_DATABASE_URL) |

### `trustmesh integrations test`

Send a harmless sample alert to one integration.

| Option | Kind | Description |
| --- | --- | --- |
| `integration_id` | argument | integration id |
| `--tenant` | str | tenant that owns it (the API key's tenant) |
| `--db` | str | database URL (default: TRUSTMESH_DATABASE_URL) |

## `trustmesh k8s`

Analyze a Kubernetes RBAC export for privilege-escalation paths.

| Option | Kind | Description |
| --- | --- | --- |
| `export` | argument | a 'kubectl get serviceaccounts,roles,clusterroles,rolebindings,clusterrolebindings,pods,configmaps -A -o json' export |
| `--cluster` | str | cluster name for node ids (default: cluster.name or 'cluster') |
| `--out`, `-o` | path | write the scored findings JSON to this path |
| `--explain` | flag | print the narrative for each finding |
| `--sarif` | path | write a SARIF 2.1.0 report |
| `--fail-on` | str | exit non-zero on findings at or above this severity |

## `trustmesh keys`

Create and hash API keys for the HTTP API.

Subcommands: `generate`, `hash`.

### `trustmesh keys generate`

Create random API keys and print each key with its hashed config entry.

Give the key to the client, and put only the hashed entry in
TRUSTMESH_API_KEYS (comma separated).

| Option | Kind | Description |
| --- | --- | --- |
| `--tenant`, `-t` | required | tenant the key belongs to |
| `--count` | int range | how many keys to create |

### `trustmesh keys hash`

Print the hashed config entry for an existing key read from stdin.

Use this to convert a 1.x plaintext entry without rotating the key:
`echo -n "$KEY" | trustmesh keys hash --tenant team-a`. The key is read from
standard input so it never appears in the shell history or process list.

| Option | Kind | Description |
| --- | --- | --- |
| `--tenant`, `-t` | required | tenant the key belongs to |

## `trustmesh monitor`

Detect attack-surface drift versus a previous capture and alert on new paths.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | the current environment JSON file |
| `--against` | required | the previous environment JSON to compare against |
| `--webhook` | str | POST drift alerts as JSON to this URL (opt-in) |
| `--fail-on-new` | flag | exit non-zero if any new escalation path appeared |
| `--suppressions` | path | suppressions file (default: .trustmesh.yml in this directory, if any) |
| `--no-suppressions` | flag | ignore every suppression |

## `trustmesh paths`

Each attack chain as a tree: steps, edge verbs, and the granting statements.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `--id` | str | show one finding (its tm-... id) |
| `--severity` | str | only this severity or worse: critical, high, medium, low |
| `--format`, `-f` | str | text, json, or md |

## `trustmesh query`

Reachability queries over the identity graph.

Subcommands: `what-can`, `who-can-reach`.

### `trustmesh query what-can`

Every identity NODE can control and resource it can access (forward reachability).

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `node` | argument | principal ARN, or a unique name such as 'alice' |
| `--format`, `-f` | str | text, json, or md |

### `trustmesh query who-can-reach`

Every principal that can reach NODE (reverse reachability).

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `node` | argument | target ARN, or a unique name such as 'admin' |
| `--format`, `-f` | str | text, json, or md |

## `trustmesh queue`

Inspect and manage the Redis job queue.

Subcommands: `dead`, `requeue-dead`, `status`.

### `trustmesh queue dead`

List jobs that exhausted their attempts.

| Option | Kind | Description |
| --- | --- | --- |
| `--limit` | int range | how many to show |

### `trustmesh queue requeue-dead`

Put dead-lettered jobs back on the queue with a fresh attempt count.

| Option | Kind | Description |
| --- | --- | --- |
| `--run-id` | str | only this run |

### `trustmesh queue status`

Show queue depth, retries, dead letters, and live workers.

| Option | Kind | Description |
| --- | --- | --- |
| `--json` | flag | machine-readable output |

## `trustmesh remediate`

Build a least-privilege remediation plan and measure its effect.

With ``--open-pr`` the plan is committed to a branch and opened as a pull
request (token from GITHUB_TOKEN or GH_TOKEN). With ``--usage``, grants unused
in the CloudTrail window are removed first. Nothing touches the cloud.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `--out`, `-o` | path | write the JSON patch of all edits to this path |
| `--diff` | flag | print a unified diff for each recommended edit |
| `--pr` | path | write pull-request-ready artifacts (PR body, diff, patch) to this dir |
| `--open-pr` | flag | open (or update) a pull request with the remediation |
| `--repo` | str | owner/name, for --open-pr |
| `--base` | str | base branch (default: the repository's default branch) |
| `--branch` | str | PR branch (default: trustmesh/remediate-<environment>) |
| `--policy-map` | path | JSON map of policy id -> file in this checkout, patched in place (`iac terraform --policy-map` writes one) |
| `--dry-run` | flag | with --open-pr: print the GitHub API calls, send none |
| `--api-url` | str | GitHub API URL (default: $GITHUB_API_URL or api.github.com) |
| `--usage` | path | observed usage from 'trustmesh ingest cloudtrail'; paths whose edges were used rank higher, and unused grants are removed first |

## `trustmesh report`

Generate a plain-language stakeholder report for an environment.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `--llm` | flag | use Claude to rephrase the summary (opt-in, needs credentials) |
| `--out`, `-o` | path | write the Markdown report to this path |

## `trustmesh scenarios`

Work with the built-in synthetic scenarios.

Subcommands: `emit`, `list`.

### `trustmesh scenarios emit`

Materialize built-in scenarios to IR-shaped JSON files.

| Option | Kind | Description |
| --- | --- | --- |
| `--out-dir`, `-o` | path | directory to write scenario environment JSON into |
| `--name`, `-n` | str | scenario name, or 'all' for every scenario |

### `trustmesh scenarios list`

List the built-in synthetic scenarios.

## `trustmesh schedule`

Scheduled scans: add, list, run, and the scheduler loop.

Subcommands: `add`, `list`, `remove`, `run`, `run-due`, `serve`.

### `trustmesh schedule add`

Add a recurring scan of an environment.

| Option | Kind | Description |
| --- | --- | --- |
| `--env` | required | stored environment id to scan |
| `--cron` | required | cron expression (UTC), or @hourly, @daily |
| `--name` | str | a display name |
| `--source` | str | 'environment' (re-analyze the stored document) or 'aws' (a live read) |
| `--profile` | str | AWS profile for --source aws |
| `--region` | str | AWS region for --source aws |
| `--tenant` | str | tenant that owns it (the API key's tenant) |
| `--db` | str | database URL (default: TRUSTMESH_DATABASE_URL) |

### `trustmesh schedule list`

List schedules with their next run and last result.

| Option | Kind | Description |
| --- | --- | --- |
| `--tenant` | str | only this tenant (default: all) |
| `--db` | str | database URL (default: TRUSTMESH_DATABASE_URL) |

### `trustmesh schedule remove`

Delete a schedule.

| Option | Kind | Description |
| --- | --- | --- |
| `schedule_id` | argument | schedule id |
| `--tenant` | str | tenant that owns it (the API key's tenant) |
| `--db` | str | database URL (default: TRUSTMESH_DATABASE_URL) |

### `trustmesh schedule run`

Run one schedule now (its next scheduled run is unchanged).

| Option | Kind | Description |
| --- | --- | --- |
| `schedule_id` | argument | schedule id |
| `--db` | str | database URL (default: TRUSTMESH_DATABASE_URL) |

### `trustmesh schedule run-due`

Run every schedule that is due, once (for cron or a Kubernetes CronJob).

| Option | Kind | Description |
| --- | --- | --- |
| `--db` | str | database URL (default: TRUSTMESH_DATABASE_URL) |

### `trustmesh schedule serve`

Run due schedules every --interval seconds until interrupted.

| Option | Kind | Description |
| --- | --- | --- |
| `--interval` | float range | seconds between checks |
| `--db` | str | database URL (default: TRUSTMESH_DATABASE_URL) |

## `trustmesh serve`

Run the TrustMesh HTTP API (requires the 'api' extra).

Configure API keys with TRUSTMESH_API_KEYS (see 'trustmesh keys generate').
Without keys the server refuses to start, except with --dev (loopback only) or
TRUSTMESH_REQUIRE_AUTH=false behind an authenticating gateway. With --ui the
web console is served at http://HOST:PORT/ui/ and calls this server.

| Option | Kind | Description |
| --- | --- | --- |
| `--host` | str | host to bind |
| `--port` | int | port to bind |
| `--dev` | flag | local development: allow running without API keys (loopback only) |
| `--ui` | flag | also serve the bundled web console at /ui/ (or set TRUSTMESH_UI=true) |

## `trustmesh timeline`

Show how a scenario's attack surface changed over time.

| Option | Kind | Description |
| --- | --- | --- |
| `scenario` | argument (optional) | scenario name with a built-in history |

## `trustmesh tui`

Explore findings, attack paths, the 3D graph, and remediation interactively.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument (optional) | path to an IR-shaped environment JSON file (or use --api and --env) |
| `--api` | str | base URL of a running TrustMesh API |
| `--env` | str | environment id on the API |
| `--api-key` | str | API key for --api (prefer the TRUSTMESH_API_KEY environment variable) (env: `TRUSTMESH_API_KEY`) |
| `--renderer` | str | halfblock, braille, or ascii |
| `--timeline` | str | scenario history for the timeline view (default: the env id) |

## `trustmesh validate`

Cross-validate findings against Access Analyzer and last-accessed data.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `--access-analyzer` | path | IAM Access Analyzer list-findings export JSON |
| `--last-accessed` | path | IAM service-last-accessed export JSON |
| `--window-days` | int | a service unused within this window is flagged |

## `trustmesh version`

Print the installed TrustMesh version.

## `trustmesh why`

Explain whether a principal may perform an action, and which rule decides.

| Option | Kind | Description |
| --- | --- | --- |
| `environment` | argument | path to an IR-shaped environment JSON file |
| `principal` | argument | principal id (ARN) or name |
| `action` | argument | action to test, e.g. s3:GetObject |
| `resource` | argument (optional) | target resource ARN (default: *) |

## `trustmesh worker`

Run jobs from the Redis queue until stopped (Ctrl+C or SIGTERM).

| Option | Kind | Description |
| --- | --- | --- |
| `--concurrency` | int range | jobs run at once (default TRUSTMESH_WORKER_CONCURRENCY) |
| `--isolation` | str | process (killable on timeout) or thread (default TRUSTMESH_WORKER_ISOLATION) |
| `--burst` | flag | exit once the queue is empty |
| `--name` | str | worker name (default host-pid) |
| `--metrics-port` | int range | serve Prometheus metrics on this port (0 = off) |
