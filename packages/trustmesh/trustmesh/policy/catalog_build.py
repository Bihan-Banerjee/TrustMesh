"""Build the action catalog from AWS's Service Authorization Reference.

AWS publishes the reference as machine-readable JSON: an index of services at
:data:`SOURCE`, and one document per service with its actions, resource types,
and condition keys. :func:`build_catalog` turns those documents into the
catalog format TrustMesh ships (``trustmesh/data/actions.json``, version 2):

.. code-block:: json

    {"version": 2, "source": "...", "generated": "2026-12-16",
     "services": {"sts": {"name": "AWS Security Token Service",
                          "condition_keys": ["sts:ExternalId", "..."],
                          "actions": {"AssumeRole": {"access": "Write",
                                                     "resources": ["role"],
                                                     "condition_keys": ["..."]}}}}}

Only the documents AWS publishes are read; nothing is sent. The fetcher is
injectable so tests run on fixtures.
"""

from __future__ import annotations

import datetime as dt
import json
import urllib.request
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from typing import Any

SOURCE = "https://servicereference.us-east-1.amazonaws.com/"
CATALOG_VERSION = 2

Fetch = Callable[[str], Any]


class CatalogBuildError(RuntimeError):
    """The reference could not be read or did not look like the reference."""


def fetch_json(url: str, *, timeout: float = 30.0, attempts: int = 3) -> Any:
    """GET a JSON document from the reference host, with a few retries."""

    if not url.startswith(SOURCE):
        raise CatalogBuildError(f"refusing to fetch outside the reference: {url}")
    last: Exception | None = None
    for _ in range(attempts):
        try:
            request = urllib.request.Request(url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except Exception as exc:  # network errors, bad JSON
            last = exc
    raise CatalogBuildError(f"could not read {url}: {last}") from last


def access_level(properties: Mapping[str, Any]) -> str:
    """The IAM access level, from the reference's action annotations."""

    if properties.get("IsPermissionManagement"):
        return "Permissions management"
    if properties.get("IsTaggingOnly"):
        return "Tagging"
    if properties.get("IsWrite"):
        return "Write"
    if properties.get("IsList"):
        return "List"
    return "Read"


def convert_service(document: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
    """One service document to ``(prefix, catalog entry)``."""

    prefix = str(document.get("Name", "")).lower()
    if not prefix or not isinstance(document.get("Actions"), list):
        raise CatalogBuildError("not a service reference document")
    actions: dict[str, Any] = {}
    for action in document["Actions"]:
        name = action.get("Name")
        if not name:
            continue
        properties = (action.get("Annotations") or {}).get("Properties") or {}
        actions[name] = {
            "access": access_level(properties),
            "resources": sorted(
                {r["Name"] for r in action.get("Resources") or [] if r.get("Name")}
            ),
            "condition_keys": sorted(set(action.get("ActionConditionKeys") or [])),
        }
    keys = sorted(
        {k["Name"] for k in document.get("ConditionKeys") or [] if k.get("Name")}
    )
    entry = {
        "name": document.get("ServiceName", prefix),
        "condition_keys": keys,
        "actions": dict(sorted(actions.items())),
    }
    return prefix, entry


def build_catalog(
    *,
    fetch: Fetch = fetch_json,
    max_workers: int = 16,
    today: dt.date | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Read the whole reference and return the catalog document."""

    index = fetch(SOURCE)
    if not isinstance(index, list) or not index:
        raise CatalogBuildError("the service index is empty or malformed")
    urls = [
        str(entry["url"])
        for entry in index
        if isinstance(entry, dict) and entry.get("url") and entry.get("service")
    ]

    def one(url: str) -> tuple[str, dict[str, Any]]:
        result = convert_service(fetch(url))
        if progress is not None:
            progress(result[0])
        return result

    with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
        converted = list(pool.map(one, urls))

    services: dict[str, Any] = {}
    for prefix, entry in converted:
        if prefix in services:  # one prefix split over documents: merge
            services[prefix]["actions"].update(entry["actions"])
            services[prefix]["actions"] = dict(
                sorted(services[prefix]["actions"].items())
            )
            services[prefix]["condition_keys"] = sorted(
                {*services[prefix]["condition_keys"], *entry["condition_keys"]}
            )
        else:
            services[prefix] = entry
    return {
        "version": CATALOG_VERSION,
        "source": SOURCE,
        "generated": (today or dt.datetime.now(dt.UTC).date()).isoformat(),
        "services": dict(sorted(services.items())),
    }


def dump_catalog(catalog: Mapping[str, Any]) -> str:
    """Serialize with one action per line, so a weekly refresh diffs cleanly."""

    lines = ["{"]
    lines.append(f'  "version": {json.dumps(catalog["version"])},')
    lines.append(f'  "source": {json.dumps(catalog["source"])},')
    lines.append(f'  "generated": {json.dumps(catalog["generated"])},')
    lines.append('  "services": {')
    services = list(catalog["services"].items())
    for s_index, (prefix, entry) in enumerate(services):
        lines.append(f"    {json.dumps(prefix)}: {{")
        lines.append(f'      "name": {json.dumps(entry["name"])},')
        lines.append(
            f'      "condition_keys": {json.dumps(entry["condition_keys"], separators=(",", ":"))},'
        )
        lines.append('      "actions": {')
        actions = list(entry["actions"].items())
        for a_index, (name, action) in enumerate(actions):
            comma = "," if a_index < len(actions) - 1 else ""
            body = json.dumps(action, separators=(",", ":"))
            lines.append(f"        {json.dumps(name)}: {body}{comma}")
        lines.append("      }")
        lines.append("    }" + ("," if s_index < len(services) - 1 else ""))
    lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def diff_summary(old: Mapping[str, Any], new: Mapping[str, Any]) -> dict[str, list[str]]:
    """Actions added and removed between two catalogs (v1 or v2)."""

    def actions(doc: Mapping[str, Any]) -> set[str]:
        out: set[str] = set()
        for prefix, entry in (doc.get("services") or {}).items():
            names = entry["actions"] if isinstance(entry, dict) else entry
            out.update(f"{prefix}:{name}" for name in names)
        return out

    before, after = actions(old), actions(new)
    return {"added": sorted(after - before), "removed": sorted(before - after)}
