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

    # Persistence.
    database_url: str = "sqlite:///trustmesh.db"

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
