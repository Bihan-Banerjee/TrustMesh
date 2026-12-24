"""API keys: hashed storage, constant-time verification, and tenant mapping.

Configured keys are never kept in plaintext in memory once parsed. Each entry is
reduced to the SHA-256 digest of the key, so the configuration itself can hold only
digests (``sha256:<hex>:tenant``) and a leaked config or process dump does not leak
usable credentials.

Verification hashes the presented key, finds the candidate entry by digest, and
confirms with :func:`hmac.compare_digest`. The lookup is keyed on a digest the
caller cannot steer toward a stored value, so it reveals nothing useful about
other keys; the final comparison is constant time regardless.

Every key also has a short, non-secret **key id** (a digest prefix) that is safe to
put in logs, metrics, and the audit trail, so operators can tell which key made a
request and rotate it without ever seeing the key.

Accepted configuration form (``TRUSTMESH_API_KEYS``, comma separated):

* ``sha256:<64 hex>:<tenant>``, produced by ``trustmesh keys generate``

``TRUSTMESH_API_KEY`` holds one ``sha256:<64 hex>`` entry for the default tenant.
Plaintext entries (``<key>:<tenant>``), accepted with a warning in 1.x, are refused
since 2.0.0; ``trustmesh keys hash`` converts one without rotating the key.

A tenant may hold several keys, which is how keys are rotated: add the new key,
move clients over, then remove the old one.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field

from trustmesh.config import Settings

KEY_ID_LENGTH = 12
KEY_PREFIX = "tm_"
DEFAULT_TENANT = "default"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class KeyConfigError(ValueError):
    """An API key entry in the configuration is malformed."""


@dataclass(frozen=True)
class ApiKey:
    """One configured key, reduced to its digest."""

    key_id: str
    digest: bytes = field(repr=False)
    tenant: str


@dataclass(frozen=True)
class KeyRing:
    """All configured keys, indexed by digest."""

    keys: dict[str, ApiKey]

    def __bool__(self) -> bool:
        return bool(self.keys)

    def __len__(self) -> int:
        return len(self.keys)

    def tenants(self) -> set[str]:
        return {key.tenant for key in self.keys.values()}

    def authenticate(self, presented: str | None) -> ApiKey | None:
        """The matching key for ``presented``, or ``None``."""

        if not presented:
            return None
        digest = hashlib.sha256(presented.encode("utf-8")).digest()
        candidate = self.keys.get(digest.hex())
        if candidate is None:
            return None
        return candidate if hmac.compare_digest(candidate.digest, digest) else None


def hash_key(key: str) -> str:
    """The hex SHA-256 digest used in ``sha256:<hex>:tenant`` entries."""

    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def key_id_for_digest(digest_hex: str) -> str:
    return digest_hex[:KEY_ID_LENGTH]


def generate_key() -> str:
    """A new random API key (256 bits of entropy, URL safe)."""

    return KEY_PREFIX + secrets.token_urlsafe(32)


def config_entry(key: str, tenant: str) -> str:
    """The hashed configuration entry for ``key`` in ``tenant``."""

    _check_tenant(tenant)
    return f"sha256:{hash_key(key)}:{tenant}"


def parse_entry(
    entry: str, default_tenant: str = DEFAULT_TENANT, setting: str = "TRUSTMESH_API_KEYS"
) -> ApiKey:
    """Parse one ``sha256:<hex>[:tenant]`` configuration entry."""

    entry = entry.strip()
    if not entry.startswith("sha256:"):
        raise _plaintext_refused(entry, setting)
    _, _, rest = entry.partition(":")
    digest_hex, _, tenant = rest.partition(":")
    digest_hex = digest_hex.strip().lower()
    if not _HEX64.match(digest_hex):
        raise KeyConfigError(
            f"a 'sha256:' entry in {setting} must carry 64 hex characters "
            f"(key id {digest_hex[:KEY_ID_LENGTH] or '<empty>'})"
        )
    tenant = tenant.strip() or default_tenant
    _check_tenant(tenant)
    return ApiKey(
        key_id=key_id_for_digest(digest_hex),
        digest=bytes.fromhex(digest_hex),
        tenant=tenant,
    )


def load_keyring(settings: Settings) -> KeyRing:
    """Build the key ring from ``TRUSTMESH_API_KEYS`` and ``TRUSTMESH_API_KEY``."""

    keys: dict[str, ApiKey] = {}
    for raw in settings.api_keys.split(","):
        if raw.strip():
            _add(keys, parse_entry(raw))
    single = (settings.api_key or "").strip()
    if single:
        _add(keys, parse_entry(single, setting="TRUSTMESH_API_KEY"))
    return KeyRing(keys=keys)


def _plaintext_refused(entry: str, setting: str) -> KeyConfigError:
    """The error for a plaintext entry. It names the key only by its key id."""

    key = entry.partition(":")[0].strip() if setting == "TRUSTMESH_API_KEYS" else entry
    key_id = key_id_for_digest(hash_key(key)) if key else "<empty>"
    return KeyConfigError(
        f"{setting} holds a plaintext API key (key id {key_id}). Plaintext keys "
        "were removed in 2.0.0: replace the entry with the output of "
        "'trustmesh keys hash --tenant <tenant>' (the key itself keeps working)."
    )


def _add(keys: dict[str, ApiKey], key: ApiKey) -> None:
    existing = keys.get(key.digest.hex())
    if existing is not None and existing.tenant != key.tenant:
        raise KeyConfigError(
            f"API key {key.key_id} is configured for two tenants "
            f"({existing.tenant!r} and {key.tenant!r})"
        )
    keys.setdefault(key.digest.hex(), key)


def _check_tenant(tenant: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", tenant):
        raise KeyConfigError(
            f"invalid tenant name {tenant!r}: use 1-128 letters, digits, '.', '_' or '-'"
        )
