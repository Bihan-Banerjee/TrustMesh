"""Centralized, validated runtime configuration.

Every tunable the service reads comes from one typed ``Settings`` object sourced
from ``TRUSTMESH_*`` environment variables, so configuration is validated once and
documented in a single place instead of scattered ``os.environ`` lookups. Settings
are read fresh each call (not cached) so the test suite and a reloaded process pick
up changes.
"""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_CORS_REGEX = r"http://(localhost|127\.0\.0\.1):\d+"


class Settings(BaseSettings):
    """Runtime configuration, from the ``TRUSTMESH_`` environment namespace."""

    model_config = SettingsConfigDict(env_prefix="TRUSTMESH_", extra="ignore")

    # Service identity.
    service_name: str = "trustmesh"
    log_level: str = "INFO"

    # Authentication and multi-tenancy.
    api_key: str | None = None
    api_keys: str = ""  # "key1:tenantA,key2:tenantB"

    # Edge protections.
    max_body_bytes: int = Field(default=5_000_000, ge=0)
    rate_limit: int = Field(default=240, ge=1)
    rate_window: int = Field(default=60, ge=1)
    max_entities: int = Field(default=500_000, ge=1)

    # Persistence.
    database_url: str = "sqlite:///trustmesh.db"

    # CORS.
    cors_origin_regex: str = DEFAULT_CORS_REGEX

    # Tracing (OpenTelemetry). The exporter honors the standard OTEL_* variables.
    otel_enabled: bool = False

    def api_key_map(self) -> dict[str, str]:
        """Build a ``key -> tenant`` map from ``api_keys`` and ``api_key``."""

        keys: dict[str, str] = {}
        for pair in self.api_keys.split(","):
            pair = pair.strip()
            if not pair:
                continue
            key, _, tenant = pair.partition(":")
            key = key.strip()
            if key:
                keys[key] = tenant.strip() or "default"
        if self.api_key:
            keys.setdefault(self.api_key, "default")
        return keys


def get_settings() -> Settings:
    """Return a fresh, validated :class:`Settings` from the environment."""

    return Settings()
