"""Integration secrets at rest: Fernet with key rotation.

``TRUSTMESH_SECRET_KEY`` holds one or more Fernet keys, comma separated, newest
first. The first key encrypts; every key decrypts, so a new key can be put in
front, ``trustmesh integrations rotate`` re-encrypts every stored secret with
it, and the old key can then be removed. Webhook URLs, routing keys and API
tokens are stored only as Fernet tokens and are never returned by the API or
printed by the CLI. No cloud credentials are stored at all: scheduled scans use
the server's own role or workload identity.
"""

from __future__ import annotations

import json
import os
from typing import Any

ENV_VAR = "TRUSTMESH_SECRET_KEY"


class SecretKeyError(RuntimeError):
    """No key is configured, a key is malformed, or a token does not decrypt."""


def generate_key() -> str:
    from cryptography.fernet import Fernet

    return Fernet.generate_key().decode("ascii")


class SecretBox:
    """Encrypt and decrypt integration configs with the configured keys."""

    def __init__(self, keys: list[str]) -> None:
        from cryptography.fernet import Fernet, MultiFernet

        if not keys:
            raise SecretKeyError(
                f"no secret key: set {ENV_VAR} (generate one with "
                "'trustmesh integrations key')"
            )
        try:
            self._fernet = MultiFernet([Fernet(k.encode("ascii")) for k in keys])
        except (ValueError, TypeError) as exc:
            raise SecretKeyError(f"{ENV_VAR} holds a malformed Fernet key") from exc

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> SecretBox:
        source = os.environ if environ is None else environ
        raw = source.get(ENV_VAR, "")
        return cls([k.strip() for k in raw.split(",") if k.strip()])

    def encrypt(self, data: dict[str, Any]) -> str:
        payload = json.dumps(data, sort_keys=True).encode("utf-8")
        return self._fernet.encrypt(payload).decode("ascii")

    def decrypt(self, token: str) -> dict[str, Any]:
        from cryptography.fernet import InvalidToken

        try:
            payload = self._fernet.decrypt(token.encode("ascii"))
        except InvalidToken as exc:
            raise SecretKeyError(
                f"a stored secret does not decrypt with any key in {ENV_VAR}"
            ) from exc
        data = json.loads(payload)
        if not isinstance(data, dict):
            raise SecretKeyError("a stored secret is not a JSON object")
        return data

    def rotate(self, token: str) -> str:
        """Re-encrypt ``token`` with the first (newest) key."""

        from cryptography.fernet import InvalidToken

        try:
            return self._fernet.rotate(token.encode("ascii")).decode("ascii")
        except InvalidToken as exc:
            raise SecretKeyError(
                f"a stored secret does not decrypt with any key in {ENV_VAR}"
            ) from exc
