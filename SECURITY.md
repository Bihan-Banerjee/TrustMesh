# Security Policy

TrustMesh is a security tool. Please treat vulnerabilities in it with the same care
you would want for the cloud environments it analyzes.

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.x     | Yes: security fixes ship as patch releases (`1.N.x`) |
| < 1.0   | No |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Report it privately through GitHub's private vulnerability reporting: open the
repository's **Security** tab and choose **Report a vulnerability**. Include:

- the affected version (`trustmesh version`) and how TrustMesh was installed or
  deployed;
- a description of the issue and its impact;
- steps to reproduce, or a proof of concept. Please use synthetic data, never a
  real cloud export.

We aim to:

- acknowledge a report within 3 business days;
- give an initial assessment within 10 business days;
- ship a fix or mitigation as a patch release, credited in `CHANGELOG.md` unless you
  ask us not to.

## Deployment posture (1.x)

- **Analysis is read-only.** TrustMesh never changes your cloud. Live ingestion uses
  only the read-only credentials you supply. Remediations are produced as diffs,
  patches, and pull-request artifacts for a human to review and apply.
- **The HTTP API is designed to sit behind a gateway.** Terminate TLS (ideally
  mutual TLS) at a reverse proxy and always configure API keys
  (`TRUSTMESH_API_KEYS`).
  - In 1.0.0, a service started without keys accepts unauthenticated requests. This
    is meant for local use only.
  - Later 1.x releases add an opt-in fail-closed mode.
  - 2.0.0 refuses to start without keys.
- **Exports are sensitive.** Environment exports, reports, and the database contain
  your IAM topology. Store them as you would any security-relevant configuration.
- **LLM reports are opt-in.** `trustmesh report --llm` sends the deterministic
  findings summary to the configured model provider. Without `--llm`, nothing
  leaves the machine.

## Scope

In scope:

- the `trustmesh` Python package;
- the `trustmesh-core` native extension;
- the HTTP API;
- the frontend;
- the published container image and Helm chart.

Findings about the deliberately vulnerable Terraform organization in
`infra/terraform` (it exists to be vulnerable) and about the synthetic scenarios are
out of scope.
