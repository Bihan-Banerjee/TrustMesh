# syntax=docker/dockerfile:1.7
#
# TrustMesh service image: the API (default command) and the job worker
# (`trustmesh worker`) from one image.
#
# Stages:
#   core    compiles the Rust core into a wheel (toolchain stays in this stage)
#   console builds the web console (Node stays in this stage)
#   wheels  builds the trustmesh wheel, with the console bundled, and downloads
#           every dependency as a wheel
#   runtime installs wheels only: no compilers, no Node, no package caches, no pip
#
# Base images are pinned by digest (Dependabot proposes updates), and the runtime
# stage applies pending Debian security updates on every build.
# Build from the repository root:
#   docker build -f infra/docker/Dockerfile -t trustmesh:dev .

FROM rust:1.89-slim-bookworm@sha256:d7fc7de78bb8c1469933aeecbf801314d30d7d6e9f0578bba4cfa285bfa37fe6 AS core
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# Bookworm's python3 is 3.11, the same ABI as the runtime image.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/maturin \
    && /opt/maturin/bin/pip install --no-cache-dir "maturin>=1.9,<2.0"
WORKDIR /build/core
COPY packages/core/ ./
RUN /opt/maturin/bin/maturin build --release --locked --interpreter python3 --out /wheels

FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS console
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1 AS wheels
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY packages/trustmesh/ packages/trustmesh/
# The console served by `trustmesh serve --ui` / TRUSTMESH_UI=true.
COPY --from=console /build/frontend/dist/ packages/trustmesh/trustmesh/ui_static/
# Only binary wheels for dependencies: a dependency that would need a compiler
# fails the build here instead of quietly pulling one into the image.
RUN pip wheel --wheel-dir /wheels --only-binary=:all: --no-binary=trustmesh \
        ".[api,graph,redis,otel,prod]"
COPY --from=core /wheels/ /wheels/

FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1 AS runtime
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="trustmesh" \
      org.opencontainers.image.description="Graph-based cloud IAM privilege-escalation analyzer" \
      org.opencontainers.image.source="https://github.com/Bihan-Banerjee/TrustMesh" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONFAULTHANDLER=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TRUSTMESH_DATABASE_URL="sqlite:////data/trustmesh.db"

# Security updates published since the base image was built, plus tini, which
# reaps zombies and forwards signals so SIGTERM reaches uvicorn and the worker
# (which spawns one child process per job).
# hadolint ignore=DL3005,DL3008
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends tini \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Install from the wheels stage without copying the wheels into a layer, compile
# bytecode once (the root filesystem may be read-only at run time), then remove
# the installers, which the service never needs. Versions are fixed by the wheels
# stage, so there is nothing to pin here.
# hadolint ignore=DL3013
RUN --mount=type=bind,from=wheels,source=/wheels,target=/wheels \
    pip install --no-index --find-links=/wheels "trustmesh[api,graph,redis,otel,prod]" trustmesh-core \
    && python -m compileall -q "$(python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')" \
    && python -m pip uninstall -y pip setuptools wheel \
    && rm -rf /root/.cache

RUN groupadd --gid 10001 trustmesh \
    && useradd --uid 10001 --gid trustmesh --home-dir /nonexistent \
        --no-create-home --shell /usr/sbin/nologin trustmesh \
    && install -d -o 10001 -g 10001 -m 0750 /data

USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2).status == 200 else 1)"]

ENTRYPOINT ["tini", "--"]
CMD ["uvicorn", "trustmesh.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
