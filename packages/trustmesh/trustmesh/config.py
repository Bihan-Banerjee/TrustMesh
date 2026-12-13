"""Centralized, validated runtime configuration.

Every tunable the service reads comes from one typed ``Settings`` object sourced
from ``TRUSTMESH_*`` environment variables, so configuration is validated once and
documented in a single place instead of scattered ``os.environ`` lookups. Settings
are read fresh each call (not cached) so the test suite and a reloaded process pick
up changes.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_CORS_REGEX = r"http://(localhost|127\.0\.0\.1):\d+"


class Settings(BaseSettings):
    """Runtime configuration, from the ``TRUSTMESH_`` environment namespace."""

    model_config = SettingsConfigDict(env_prefix="TRUSTMESH_", extra="ignore")

    # Service identity.
    service_name: str = "trustmesh"
    log_level: str = "INFO"

    # Authentication and multi-tenancy. Entries are "sha256:<hex>:tenant" (preferred,
    # see `trustmesh keys generate`) or the deprecated plaintext "key:tenant".
    api_key: str | None = None
    api_keys: str = ""
    # Refuse to start without API keys. Opt-in in 1.x; the default in 2.0.0.
    require_auth: bool = False

    # Edge protections.
    max_body_bytes: int = Field(default=5_000_000, ge=0)
    rate_limit: int = Field(default=240, ge=1)
    rate_window: int = Field(default=60, ge=1)
    # Failed authentications allowed per client IP per window before 429.
    auth_failure_limit: int = Field(default=20, ge=1)
    # Upper bound on in-memory rate-limit buckets (least recently used evicted).
    rate_limit_max_buckets: int = Field(default=10_000, ge=1)
    # "memory" (per process) or "redis" (shared across replicas; needs redis_url).
    rate_limit_backend: Literal["memory", "redis"] = "memory"
    redis_url: str | None = None
    max_entities: int = Field(default=500_000, ge=1)

    # Audit log of API requests (who did what, per tenant).
    audit_enabled: bool = True

    # Serve the bundled web console at /ui/ (``trustmesh serve --ui`` sets it).
    ui: bool = False

    # Persistence.
    database_url: str = "sqlite:///trustmesh.db"

    # Background jobs. "inprocess" runs jobs on a thread pool inside the API
    # process (simple, not durable); "redis" queues them on a Redis stream for
    # `trustmesh worker` processes (durable, retried, horizontally scalable).
    queue_backend: Literal["inprocess", "redis"] = "inprocess"
    queue_prefix: str = Field(default="trustmesh", min_length=1, max_length=64)
    # Hard limit on one job attempt, in seconds.
    job_timeout: int = Field(default=900, ge=1)
    # Attempts per job, counting the first. Transient failures (database
    # unavailable, a crashed job process, a lost worker) are retried.
    job_max_attempts: int = Field(default=3, ge=1, le=20)
    # First retry delay in seconds; doubles per attempt, capped at 10 minutes.
    job_retry_backoff: float = Field(default=10.0, gt=0)
    # A job whose worker stops heartbeating for this long is redelivered.
    queue_visibility_timeout: int = Field(default=60, ge=5)
    # Concurrent jobs per worker process, and how each job runs: in a child
    # process (killable on timeout, uses every core) or a thread.
    worker_concurrency: int = Field(default=2, ge=1, le=64)
    worker_isolation: Literal["process", "thread"] = "process"
    # Seconds a stopping worker waits for running jobs before leaving them to be
    # redelivered.
    worker_shutdown_grace: int = Field(default=25, ge=0)
    # Port for the worker's Prometheus metrics (0 disables).
    worker_metrics_port: int = Field(default=0, ge=0, le=65535)
    # Queued or running runs with no progress for this long are failed, so a
    # client polling GET /runs/{id} always reaches a final state.
    run_stale_after: int = Field(default=21_600, ge=60)

    # CORS.
    cors_origin_regex: str = DEFAULT_CORS_REGEX

    # Tracing (OpenTelemetry). The exporter honors the standard OTEL_* variables.
    otel_enabled: bool = False

    @model_validator(mode="after")
    def _redis_backend_needs_url(self) -> Settings:
        if self.rate_limit_backend == "redis" and not self.redis_url:
            raise ValueError(
                "TRUSTMESH_RATE_LIMIT_BACKEND=redis requires TRUSTMESH_REDIS_URL"
            )
        if self.queue_backend == "redis" and not self.redis_url:
            raise ValueError("TRUSTMESH_QUEUE_BACKEND=redis requires TRUSTMESH_REDIS_URL")
        return self

    @model_validator(mode="after")
    def _stale_after_exceeds_timeout(self) -> Settings:
        if self.run_stale_after <= self.job_timeout:
            raise ValueError(
                "TRUSTMESH_RUN_STALE_AFTER must be greater than TRUSTMESH_JOB_TIMEOUT, "
                "or runs still being worked on would be failed as abandoned"
            )
        return self

    def api_key_map(self) -> dict[str, str]:
        """``plaintext key -> tenant`` for the deprecated plaintext entries only.

        Kept for 1.x compatibility. Hashed ``sha256:`` entries are not included
        (their key is unknown by design); the service authenticates through
        :func:`trustmesh.api.keys.load_keyring`, which handles both forms.
        """

        keys: dict[str, str] = {}
        for pair in self.api_keys.split(","):
            pair = pair.strip()
            if not pair or pair.startswith("sha256:"):
                continue
            key, _, tenant = pair.partition(":")
            key = key.strip()
            if key:
                keys[key] = tenant.strip() or "default"
        if self.api_key and not self.api_key.startswith("sha256:"):
            keys.setdefault(self.api_key, "default")
        return keys


def get_settings() -> Settings:
    """Return a fresh, validated :class:`Settings` from the environment."""

    return Settings()
