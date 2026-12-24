"""A generated catalog of GCP predefined roles, for complete role expansion.

Without one, predefined roles are expanded over the curated subset in
:mod:`trustmesh.gcp.iam`, and any other predefined role in an export counts as
granting nothing escalation-relevant. ``trustmesh catalog gcp-roles`` builds a
catalog from the IAM API's ``roles.list`` (``view=FULL``) with your own
credentials, or from a saved response; ``TRUSTMESH_GCP_ROLES`` points the
analyzer at it.

Only the permissions the analyzer looks for are kept, so the catalog stays small
and changing it never changes what the analyzer can conclude, only which roles
grant those permissions.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from trustmesh.gcp.iam import (
    ACT_AS,
    COMPUTE_DEPLOY,
    IMPERSONATE,
    KEY_CREATE,
    ROLES_UPDATE,
    SA_SET_IAM,
    SET_IAM_PROJECT,
)

CATALOG_ENV = "TRUSTMESH_GCP_ROLES"
CATALOG_VERSION = 1
ROLES_URL = "https://iam.googleapis.com/v1/roles"
MAX_PAGES = 100

ESCALATION_PERMISSIONS: frozenset[str] = frozenset(
    {
        SET_IAM_PROJECT,
        ROLES_UPDATE,
        "iam.roles.create",
        KEY_CREATE,
        ACT_AS,
        SA_SET_IAM,
        "iam.serviceAccounts.create",
        *IMPERSONATE,
        *COMPUTE_DEPLOY,
    }
)


class GcpCatalogError(ValueError):
    """A role catalog or roles.list response is malformed."""


class _Session(Protocol):
    def get(self, url: str, params: Mapping[str, Any], timeout: float) -> Any: ...


def iter_roles(document: Any) -> Iterator[Mapping[str, Any]]:
    """The role objects in a roles.list response, a list of them, or a page list."""

    if isinstance(document, Mapping):
        roles = document.get("roles", [])
    elif isinstance(document, list):
        roles = document
    else:
        raise GcpCatalogError("expected a roles.list response or a list of roles")
    if not isinstance(roles, list):
        raise GcpCatalogError("'roles' must be a list")
    for role in roles:
        if isinstance(role, Mapping) and "roles" in role and "name" not in role:
            # A list of saved pages.
            yield from iter_roles(role)
            continue
        if not isinstance(role, Mapping) or not isinstance(role.get("name"), str):
            raise GcpCatalogError("every role needs a string 'name'")
        yield role


def build_catalog(roles: Iterable[Mapping[str, Any]], source: str) -> dict[str, Any]:
    """The catalog document: each role's escalation-relevant permissions."""

    kept: dict[str, list[str]] = {}
    scanned = 0
    for role in roles:
        scanned += 1
        permissions = role.get("includedPermissions", [])
        if not isinstance(permissions, list):
            raise GcpCatalogError(f"{role['name']}: 'includedPermissions' must be a list")
        relevant = sorted({str(p) for p in permissions} & ESCALATION_PERMISSIONS)
        if relevant:
            kept[str(role["name"])] = relevant
    return {
        "version": CATALOG_VERSION,
        "generated": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "source": source,
        "roles_scanned": scanned,
        "roles": dict(sorted(kept.items())),
    }


def fetch_roles(session: _Session, timeout: float = 30.0) -> list[Mapping[str, Any]]:
    """Every predefined role, with permissions, from the IAM API (read-only)."""

    roles: list[Mapping[str, Any]] = []
    token = ""
    for _ in range(MAX_PAGES):
        params: dict[str, Any] = {"view": "FULL", "pageSize": 1000}
        if token:
            params["pageToken"] = token
        response = session.get(ROLES_URL, params=params, timeout=timeout)
        status = getattr(response, "status_code", 200)
        if status != 200:
            raise GcpCatalogError(f"roles.list returned HTTP {status}")
        page = response.json()
        roles.extend(iter_roles(page))
        token = str(page.get("nextPageToken") or "")
        if not token:
            return roles
    raise GcpCatalogError(f"roles.list did not finish within {MAX_PAGES} pages")


def default_session() -> _Session:
    """An authorized session from Application Default Credentials."""

    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    credentials, _ = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"]
    )
    return AuthorizedSession(credentials)  # type: ignore[no-any-return]


def catalog_path() -> Path | None:
    raw = os.environ.get(CATALOG_ENV, "").strip()
    return Path(raw) if raw else None


def load_catalog(path: Path | None = None) -> dict[str, frozenset[str]]:
    """``role name -> permissions`` from a catalog file (empty when none is set)."""

    path = path or catalog_path()
    if path is None:
        return {}
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GcpCatalogError(f"cannot read the GCP role catalog {path}: {exc}") from exc
    if not isinstance(document, Mapping) or document.get("version") != CATALOG_VERSION:
        raise GcpCatalogError(
            f"{path} is not a version {CATALOG_VERSION} GCP role catalog"
        )
    roles = document.get("roles")
    if not isinstance(roles, Mapping):
        raise GcpCatalogError(f"{path}: 'roles' must be an object")
    return {
        str(name): frozenset(str(p) for p in perms if str(p) in ESCALATION_PERMISSIONS)
        for name, perms in roles.items()
        if isinstance(perms, list)
    }
