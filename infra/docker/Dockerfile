# Multi-stage build: compile the native Rust core, then assemble a slim runtime.

FROM rust:1-slim AS core
WORKDIR /build
RUN pip install --no-cache-dir maturin || true
COPY packages/core /build/core
# The wheel is built in the Python stage; here we only warm the cargo cache.
RUN cd /build/core && cargo build --release || true

FROM python:3.11-slim AS runtime
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

# Build tools for maturin/pyo3; removed after the wheel is built.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential curl \
    && curl https://sh.rustup.rs -sSf | sh -s -- -y \
    && rm -rf /var/lib/apt/lists/*
ENV PATH="/root/.cargo/bin:${PATH}"

COPY pyproject.toml README.md LICENSE /app/
COPY packages /app/packages

RUN pip install maturin \
    && pip install -e ".[api,graph]" \
    && (cd packages/core && maturin develop --release)

# Run as an unprivileged user.
RUN useradd --create-home --uid 10001 appuser && chown -R appuser:appuser /app
USER appuser

ENV TRUSTMESH_DATABASE_URL="sqlite:////app/data/trustmesh.db"
RUN mkdir -p /app/data

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2).status==200 else 1)"

CMD ["uvicorn", "trustmesh.api:app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
