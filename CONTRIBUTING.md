# Contributing to TrustMesh

Thanks for helping. This guide covers the development setup, the checks every
change must pass, and how releases and the changelog work.

## Development setup

Requirements: Python 3.11+, Node 22.12+ (CI uses 24), and Rust (stable) for the
optional native core. Docker, Helm, and Terraform are only needed for
infrastructure changes.

```bash
python -m venv .venv
# Windows: .\.venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -e ".[dev,graph,api,aws,bench]"

# Optional: build the native matcher (falls back to pure Python without it)
pip install maturin
cd packages/core && maturin develop --release && cd ../..

# Frontend
cd frontend && npm ci && cd ..
```

Optional git hooks: `pip install pre-commit && pre-commit install`.

## The check suite (the "Phase Gate")

Every change must pass all of these before it is merged. CI runs the same set.

| Area | Commands |
|------|----------|
| Python lint and format | `ruff check .` and `ruff format --check .` |
| Python types | `mypy` (strict) |
| Python tests | `pytest --cov` (coverage may not drop below the configured floor) |
| Python dependencies | `pip-audit --skip-editable` (no known vulnerabilities allowed) |
| Rust core (`packages/core`) | `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, `cargo audit` |
| Frontend (`frontend`) | `npm audit --audit-level=high`, `npm run typecheck`, `npm test`, `npm run build` |
| Terraform (`infra/terraform`) | `terraform fmt -check -recursive`, `terraform init -backend=false -lockfile=readonly`, `terraform validate` |
| Container (`infra/docker`) | hadolint, `docker build -f infra/docker/Dockerfile -t trustmesh:local .`, Trivy (no fixable HIGH/CRITICAL), `python scripts/compose_smoke.py --no-build` |
| Helm (`infra/helm`) | `helm lint --strict` with each `ci/*.yaml`, kubeconform, `pytest tests/infra/test_helm_chart.py`, `python scripts/helm_smoke.py --context <kind-or-k3d> --shape small` and `--shape scaled` |
| Workflows | actionlint; every action pinned to a commit SHA |
| Performance | `python benchmarks/run.py --quick` then `python benchmarks/compare.py` |

**Golden scenarios.** `scenarios/*/expected-*.json` pin the exact paths and findings
for each scenario. If your change alters them on purpose:

1. Regenerate them with `python scripts/regen_goldens.py`.
2. Review the diff.
3. Explain the change in the changelog.

Never regenerate them just to make a test pass.

## Changelog

`CHANGELOG.md` follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

- Add your entry under `## [Unreleased]`, in the right category: Added, Changed,
  Deprecated, Removed, Fixed, or Security.
- Write it for users: say what changed and why it matters, not which files moved.
- CI fails a pull request that touches `packages/` without a changelog entry. For
  purely internal changes, apply the `no-changelog` label.

## Versioning and releases

TrustMesh uses [Semantic Versioning](https://semver.org/).

- **The version has a single source:** `__version__` in
  `packages/trustmesh/trustmesh/__init__.py`.
- **Keep the other versions in step.** Bump these to match:
  - `packages/core/Cargo.toml`;
  - `frontend/package.json` and `frontend/package-lock.json`;
  - `infra/helm/Chart.yaml`.

  `tests/test_version_consistency.py` enforces it.
- **Release cadence:**
  - a roadmap phase is a minor release (`1.N.0`);
  - a fix between phases is a patch release (`1.N.x`).
- **Breaking changes** land as opt-in settings with deprecation warnings during 1.x
  and become defaults only in the next major release.

To cut a release:

1. Move the `[Unreleased]` entries into a new `## [X.Y.Z] - YYYY-MM-DD` section, and
   update the compare links at the bottom of the file.
2. Bump the versions listed above.
3. Run the full check suite.
4. Commit, then tag and push:

   ```bash
   git tag -a vX.Y.Z -m "TrustMesh X.Y.Z"
   git push origin <branch> vX.Y.Z
   ```

The `release` workflow builds the distributions and creates the GitHub Release. Its
notes are taken from the matching changelog section.

## Style

- **Python:** fully typed (mypy strict) and formatted by ruff.
- **Engine changes:** must keep provenance. Every edge must still say which policy
  statement allowed it.
- **Unproven is better than wrong.** If the evaluator cannot prove something, it
  must mark it "unproven" rather than assert it.
- **Writing:** no em dashes and no emojis in code, docs, or commit messages.
- **Commits:** small and focused, with an imperative subject line, for example
  "Add hashed API key support".
