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
pip install -e ".[dev,graph,api,aws,bench,tui]"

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
| Packaging | `python scripts/bundle_ui.py`, `python -m build`, `twine check --strict dist/*`, `check-wheel-contents dist/*.whl`, then `python scripts/wheel_smoke.py --dist dist --expect-native --expect-ui` with a `trustmesh-core` wheel in `dist/` |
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
- **Release cadence:** new features are a minor release (`2.N.0`), and a fix
  between them is a patch release (`2.N.x`).
- **Breaking changes** land as opt-in settings with deprecation warnings during a
  major series, and become defaults only in the next major release. The 1.x
  deprecations became the 2.0 defaults (see `docs/migration-2.0.md`).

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

The `release` workflow then:

1. builds the `trustmesh` sdist and wheel (with the web console bundled), and an
   abi3 `trustmesh-core` wheel for each platform (manylinux x86_64 and aarch64,
   musllinux x86_64, macOS x86_64 and arm64, Windows x64) plus its sdist;
2. installs them into clean virtualenvs on Linux, Windows, and macOS with Python
   3.11, 3.12, and 3.13, exercises the CLI, `doctor`, and `serve --ui`, and runs
   `trustmesh[all]` through `pipx run`;
3. creates the GitHub Release, with notes from the matching changelog section and
   a build-provenance attestation for every asset;
4. publishes to TestPyPI for a pre-release tag (`X.Y.Zrc1`), and to PyPI for a
   final tag from 2.0.0 on;
5. from 2.0.0 on, pushes the container image to `ghcr.io/<owner>/trustmesh` (the
   version tag, and `latest` for a final release) with an SBOM and provenance,
   and the Helm chart to `oci://ghcr.io/<owner>/charts`, both signed with cosign
   (keyless).

A TestPyPI dry run of an existing tag:

```bash
gh workflow run release.yml --ref vX.Y.Z -f publish=testpypi
```

### One-time publishing setup

Publishing uses trusted publishing, so no API token is stored anywhere. Before the
first upload, a maintainer must:

1. **Create two GitHub environments.** In the repository settings, create
   `testpypi` and `pypi`, and give `pypi` required reviewers.
2. **Add pending trusted publishers.** On test.pypi.org and on pypi.org, add one
   for each of `trustmesh` and `trustmesh-core`, with these fields:
   - owner `Bihan-Banerjee`;
   - repository `TrustMesh`;
   - workflow `release.yml`;
   - the matching environment name.
3. **Enable GitHub Pages** for the documentation site: Settings, Pages, Source:
   GitHub Actions. Until then the `docs` workflow builds the site but skips the
   deploy.

## Documentation

The site is built with MkDocs Material from `docs/` (`mkdocs.yml`). Most guides
include sections of the README, marked with `<!-- --8<-- [start:name] -->` and
`[end:name]`, so the README stays the single source. The CLI and API reference
pages are generated:

```bash
python -m pip install -e ".[api,docs]"
python scripts/gen_docs.py            # regenerate docs/reference/
mkdocs serve                          # preview at http://127.0.0.1:8000
mkdocs build --strict                 # what CI runs
```

`tests/test_docs.py` fails when a reference page is stale or an included section
is missing.

## Style

- **Python:** fully typed (mypy strict) and formatted by ruff.
- **Engine changes:** must keep provenance. Every edge must still say which policy
  statement allowed it.
- **Unproven is better than wrong.** If the evaluator cannot prove something, it
  must mark it "unproven" rather than assert it.
- **Writing:** no em dashes and no emojis in code, docs, or commit messages.
- **Commits:** small and focused, with an imperative subject line, for example
  "Add hashed API key support".
