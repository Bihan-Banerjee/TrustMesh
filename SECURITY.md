# Security Policy

<!-- --8<-- [start:posture] -->
TrustMesh is a security tool. Please treat vulnerabilities in it with the same care
you would want for the cloud environments it analyzes.

## Supported versions

| Version | Supported |
|---------|-----------|
| 2.x     | Yes: security fixes ship as patch releases (`2.N.x`) |
| 1.16.x  | Security fixes only, until 2027-06-30 |
| < 1.16  | No |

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

## Deployment posture

- **Analysis is read-only.** TrustMesh never changes your cloud. Live ingestion uses
  only the read-only credentials you supply. Remediations are produced as diffs,
  patches, and pull-request artifacts for a human to review and apply.
- **The HTTP API is designed to sit behind a gateway.** Terminate TLS (ideally
  mutual TLS) at a reverse proxy. Run uvicorn with `--proxy-headers` and
  `--forwarded-allow-ips` so per-IP limits see real client addresses. With the Helm
  chart, set `api.forwardedAllowIps`.
- **Always configure API keys.**
  - Generate keys with `trustmesh keys generate`. Configure only their hashed
    `sha256:` entries in `TRUSTMESH_API_KEYS`.
  - Since 2.0.0 the service refuses to start without keys, and refuses
    plaintext entries. `trustmesh serve --dev` runs without keys on the
    loopback interface only, for local work.
  - `TRUSTMESH_REQUIRE_AUTH=false` runs the API without keys. Use it only
    behind a gateway that authenticates every request; it logs a warning at
    startup.
- **Built-in edge protections:**
  - API keys are compared in constant time against SHA-256 digests.
  - Rate limits apply per key.
  - Failed authentications are throttled per client IP.
  - Body-size limits cover chunked uploads.
  - A tenant-scoped audit trail is available at `GET /audit`.

  For several replicas, use the Redis rate-limit backend so limits are shared.
- **Keep Redis private.** Redis holds the job queue and shared rate limits. It
  stores run ids and environment ids, not cloud credentials or policies. Even so:
  - reach it only from the API and workers;
  - require a password;
  - use TLS (`rediss://`) across untrusted networks.

  A client that can write to Redis can delay or drop jobs. It cannot alter
  results, because workers only run runs the database has queued.
- **Exports are sensitive.** Environment exports, reports, and the database contain
  your IAM topology. Store them as you would any security-relevant configuration.
- **LLM reports are opt-in.** `trustmesh report --llm` sends the deterministic
  findings summary to the configured model provider. Without `--llm`, nothing
  leaves the machine.
- **Run the published deployment artifacts as shipped (1.3.0 and later).**
  - **The container image** runs as a non-root user (UID 10001) and works with a
    read-only root filesystem and every capability dropped. It contains no
    compilers or package installers.
  - **The Helm chart** applies those settings to every pod, along with the
    RuntimeDefault seccomp profile and no service-account token. It accepts only
    hashed API keys and keeps credentials in Secrets. Optional NetworkPolicies
    limit who can reach the API, worker metrics, and Redis.
  - **The compose stack** binds every port to 127.0.0.1 and uses local-only
    passwords. It is for a single machine, not for exposure.
  - **The bundled web console** (`trustmesh serve --ui`, 1.4.0 and later) is static
    and needs no key: it holds no data, and every API call it makes is
    authenticated. Its HTML is served under a strict Content-Security-Policy
    (same-origin scripts, styles, fonts, and API calls only; no framing), and it
    makes no third-party requests. The key a user enters stays in that browser
    tab's session storage.
  - **`/metrics`, `/healthz`, `/readyz`, and `/version` need no key**, so
    orchestrators and Prometheus can reach them. Expose them only on the internal
    network; the chart's NetworkPolicy can restrict the API port.

## Supply chain

- **Dependencies are audited in CI, and any known vulnerability fails the build:**
  - Python (`pip-audit`);
  - Rust (`cargo audit`);
  - the web console (`npm audit`, high and above);
  - the container image (Trivy, fixable HIGH and CRITICAL).
- **Builds are reproducible:**
  - lockfiles are committed for Rust, npm, and Terraform providers;
  - base images and every GitHub Action are pinned to digests or commit SHAs;
  - Dependabot proposes updates weekly.
- **CodeQL** analyzes the Python package, the web console, and the workflows. A
  CycloneDX SBOM is attached to every release.
- **Release assets are attested (1.4.0 and later).** Every wheel, sdist, and bundle
  on a GitHub Release has a signed build-provenance attestation (GitHub stores these
  while the repository is public). Verify a download
  with `gh attestation verify <file> --repo Bihan-Banerjee/TrustMesh`. PyPI uploads
  (from 2.0) use trusted publishing, with no stored tokens, and carry PEP 740
  attestations.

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
<!-- --8<-- [end:posture] -->
