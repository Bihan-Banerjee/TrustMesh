"""Flag granted-but-unused permissions from IAM access-advisor data.

AWS's service-last-accessed data lists, per principal, every service the principal
is granted and when it was last used. A service that has never been used, or not
used within a window, is the safest thing to remove, so this turns that data into
concrete least-privilege candidates.

Input is a parsed ``aws iam generate-service-last-accessed-details`` export::

    {"principals": [
        {"id": "arn:aws:iam::...:role/ci-deployer", "services": [
            {"service": "lambda", "last_authenticated": "2026-09-01T00:00:00Z"},
            {"service": "iam", "last_authenticated": null}
        ]}
    ]}
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from trustmesh.ir.models import Environment

if TYPE_CHECKING:
    from trustmesh.usage.model import UsageIndex


@dataclass(frozen=True)
class UnusedPermissions:
    """The used and unused service grants for one principal."""

    principal_id: str
    granted: list[str]
    used: list[str]
    unused: list[str]

    @property
    def unused_fraction(self) -> float:
        return round(len(self.unused) / len(self.granted), 4) if self.granted else 0.0


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def unused_permissions(
    export: dict[str, Any],
    *,
    env: Environment | None = None,
    window_days: int = 90,
    reference: datetime | None = None,
) -> list[UnusedPermissions]:
    """Compute used and unused service grants per principal.

    A service counts as used when it was last authenticated within ``window_days``
    of ``reference`` (defaulting to now). When ``env`` is given, only principals
    present in the environment are reported, so the output stays relevant.
    """

    ref = reference or datetime.now(tz=UTC)
    cutoff = ref - timedelta(days=window_days)
    known = {i.identity_id for i in env.identities} if env is not None else None

    results: list[UnusedPermissions] = []
    for entry in export.get("principals", []):
        principal_id = str(entry.get("id", ""))
        if known is not None and principal_id not in known:
            continue
        granted: list[str] = []
        used: list[str] = []
        unused: list[str] = []
        for service_entry in entry.get("services", []):
            service = str(service_entry.get("service", ""))
            if not service:
                continue
            granted.append(service)
            last = _parse_dt(service_entry.get("last_authenticated"))
            if last is not None and last >= cutoff:
                used.append(service)
            else:
                unused.append(service)
        results.append(
            UnusedPermissions(
                principal_id=principal_id,
                granted=sorted(granted),
                used=sorted(used),
                unused=sorted(unused),
            )
        )
    # Most wasteful grants first.
    results.sort(key=lambda r: (-len(r.unused), r.principal_id))
    return results


def usage_from_access_advisor(export: dict[str, Any]) -> UsageIndex:
    """The same export as a service-granularity :class:`UsageIndex`.

    Each used service marks every action of that service as used for the principal,
    so the data feeds the same scoring and remediation as CloudTrail. It can never
    show that a specific path was exercised; merge it with CloudTrail for that.
    """

    from trustmesh.usage.model import UsageIndex

    index = UsageIndex(sources=["access-advisor"])
    for entry in export.get("principals", []):
        principal_id = str(entry.get("id", ""))
        for service_entry in entry.get("services", []):
            service = str(service_entry.get("service", "")).lower()
            last = _parse_dt(service_entry.get("last_authenticated"))
            if principal_id and service and last is not None:
                key = (principal_id, service)
                current = index.services.get(key)
                if current is None or last > current:
                    index.services[key] = last
    if index.services:
        index.window_end = max(index.services.values())
    return index
