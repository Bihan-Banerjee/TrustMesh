"""The service action catalog and action-set expansion.

The catalog is the IAM action universe, loaded from ``trustmesh/data/actions.json``.
Since 1.9.0 that file is generated from AWS's Service Authorization Reference
(``trustmesh catalog update``, :mod:`trustmesh.policy.catalog_build`). For every
action it records the access level, the resource types, and the condition keys.
``TRUSTMESH_CATALOG`` points the loader at another file, such as one a user
refreshed themselves.

The escalation-relevant actions live apart, in the curated
``trustmesh/data/escalation_annotations.json``, so refreshing the catalog never
changes technique matching on its own.

Uses of the catalog:

- expanding a wildcard action pattern (``s3:*``, ``s3:Get*``) to concrete
  actions, and ``NotAction`` ("every action except these"), which cannot be
  evaluated without knowing the universe;
- telling whether a condition key exists at all, so an unproven condition on a
  key no service defines (usually a typo) is reported as such.

Expansion uses the bulk matcher in :mod:`trustmesh.policy.matching`, so it runs
on the native core when that is present.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from trustmesh.policy.matching import expand_matches

CATALOG_ENV = "TRUSTMESH_CATALOG"

# Global condition keys (the aws: namespace) that apply to every service. Service
# documents list some of them per action; this completes the set.
GLOBAL_CONDITION_KEYS: tuple[str, ...] = (
    "aws:CalledVia",
    "aws:CalledViaFirst",
    "aws:CalledViaLast",
    "aws:ChatbotSourceArn",
    "aws:CurrentTime",
    "aws:EpochTime",
    "aws:Ec2InstanceSourcePrivateIPv4",
    "aws:Ec2InstanceSourceVpc",
    "aws:FederatedProvider",
    "aws:MultiFactorAuthAge",
    "aws:MultiFactorAuthPresent",
    "aws:PrincipalAccount",
    "aws:PrincipalArn",
    "aws:PrincipalIsAWSService",
    "aws:PrincipalOrgID",
    "aws:PrincipalOrgPaths",
    "aws:PrincipalServiceName",
    "aws:PrincipalServiceNamesList",
    "aws:PrincipalTag/${TagKey}",
    "aws:PrincipalType",
    "aws:referer",
    "aws:RequestedRegion",
    "aws:RequestTag/${TagKey}",
    "aws:ResourceAccount",
    "aws:ResourceOrgID",
    "aws:ResourceOrgPaths",
    "aws:ResourceTag/${TagKey}",
    "aws:SecureTransport",
    "aws:SourceAccount",
    "aws:SourceArn",
    "aws:SourceIdentity",
    "aws:SourceIp",
    "aws:SourceOrgID",
    "aws:SourceOrgPaths",
    "aws:SourceOwner",
    "aws:SourceVpc",
    "aws:SourceVpce",
    "aws:TagKeys",
    "aws:TokenIssueTime",
    "aws:UserAgent",
    "aws:userid",
    "aws:username",
    "aws:ViaAWSService",
    "aws:VpceAccount",
    "aws:VpceOrgID",
    "aws:VpceOrgPaths",
    "aws:VpcSourceIp",
    "ec2:RoleDelivery",
    "ec2:SourceInstanceArn",
    "glue:RoleAssumedBy",
    "glue:CredentialIssuingService",
    "lambda:SourceFunctionArn",
    "ssm:SourceInstanceArn",
    "identitystore:UserId",
)

_TEMPLATE = re.compile(r"\$\{[^}]*\}")


@dataclass(frozen=True)
class ActionInfo:
    """What the reference says about one action."""

    action: str
    access: str = ""
    resources: tuple[str, ...] = ()
    condition_keys: tuple[str, ...] = ()


class ActionCatalog:
    """An immutable view over the known IAM action universe."""

    def __init__(
        self,
        services: dict[str, Any],
        *,
        version: int = 1,
        generated: str = "",
        source: str = "",
        service_names: dict[str, str] | None = None,
        condition_keys: tuple[str, ...] = (),
    ) -> None:
        self.version = version
        self.generated = generated
        self.source = source
        self._service_names = dict(service_names or {})
        self._info: dict[str, ActionInfo] = {}
        by_service: dict[str, list[str]] = {}
        for service, actions in services.items():
            prefix = service.lower()
            names: list[str] = []
            # v1: a list of names; v2: name -> details.
            items: Iterable[tuple[str, Any]] = (
                actions.items()
                if isinstance(actions, dict)
                else ((a, {}) for a in actions)
            )
            for name, details in items:
                full = f"{prefix}:{name}"
                names.append(full)
                self._info[full.lower()] = ActionInfo(
                    action=full,
                    access=str(details.get("access", "")),
                    resources=tuple(details.get("resources", ())),
                    condition_keys=tuple(details.get("condition_keys", ())),
                )
            by_service[prefix] = names
        self._actions: tuple[str, ...] = tuple(
            a for names in by_service.values() for a in names
        )
        self._by_service = {k: tuple(v) for k, v in by_service.items()}
        self._service_keys = condition_keys
        self._key_index: tuple[frozenset[str], re.Pattern[str] | None] | None = None

    def _keys(self) -> tuple[frozenset[str], re.Pattern[str] | None]:
        """The condition-key index, built on first use (it is the slow part)."""

        if self._key_index is None:
            exact: set[str] = set()
            templates: set[str] = set()
            all_keys = [*GLOBAL_CONDITION_KEYS, *self._service_keys]
            for info in self._info.values():
                all_keys.extend(info.condition_keys)
            for key in all_keys:
                if "${" in key:
                    templates.add(key)
                else:
                    exact.add(key.lower())
            pattern = "|".join(
                ".+".join(re.escape(part) for part in _TEMPLATE.split(key))
                for key in sorted(templates)
            )
            compiled = re.compile(f"(?:{pattern})", re.IGNORECASE) if pattern else None
            self._key_index = (frozenset(exact), compiled)
        return self._key_index

    # -- actions ------------------------------------------------------------------

    @property
    def all_actions(self) -> tuple[str, ...]:
        return self._actions

    @property
    def services(self) -> tuple[str, ...]:
        return tuple(self._by_service)

    def service_name(self, service: str) -> str:
        return self._service_names.get(service.lower(), service)

    def service_actions(self, service: str) -> tuple[str, ...]:
        return self._by_service.get(service.lower(), ())

    def knows(self, action: str) -> bool:
        """True if the exact action is in the catalog (case-insensitive)."""

        return action.lower() in self._info

    def info(self, action: str) -> ActionInfo | None:
        return self._info.get(action.lower())

    def expand(self, patterns: list[str]) -> set[str]:
        """Expand action patterns to the set of concrete catalog actions.

        A pattern that matches nothing in the catalog contributes nothing here.
        Evaluation of a concrete requested action never depends on the catalog;
        the catalog only drives enumeration and ``NotAction``.
        """

        return set(expand_matches(patterns, list(self._actions), True))

    def expand_not_action(self, not_action_patterns: list[str]) -> set[str]:
        """Every catalog action NOT matched by any pattern (``NotAction``)."""

        excluded = self.expand(not_action_patterns)
        return {action for action in self._actions if action not in excluded}

    # -- condition keys -------------------------------------------------------------

    def knows_condition_key(self, key: str) -> bool:
        """Whether some service (or the global aws: set) defines this key.

        Templated keys such as ``aws:RequestTag/${TagKey}`` match any concrete
        tag key. A catalog without condition keys (the v1 format) knows every key,
        so nothing is flagged by mistake.
        """

        if self.version < 2:
            return True
        exact, templates = self._keys()
        if key.lower() in exact:
            return True
        return bool(templates and templates.fullmatch(key))


def catalog_from_document(payload: dict[str, Any]) -> ActionCatalog:
    services = payload.get("services", {})
    version = int(payload.get("version", 1))
    names: dict[str, str] = {}
    keys: list[str] = []
    flat: dict[str, Any] = {}
    for prefix, entry in services.items():
        if version >= 2 and isinstance(entry, dict) and "actions" in entry:
            names[prefix.lower()] = str(entry.get("name", prefix))
            keys.extend(entry.get("condition_keys", ()))
            flat[prefix] = entry["actions"]
        else:
            flat[prefix] = entry
    return ActionCatalog(
        flat,
        version=version,
        generated=str(payload.get("generated", "")),
        source=str(payload.get("source", "")),
        service_names=names,
        condition_keys=tuple(keys),
    )


def catalog_path() -> Path | None:
    """The override file from ``TRUSTMESH_CATALOG``, if one is set."""

    value = os.environ.get(CATALOG_ENV, "").strip()
    return Path(value) if value else None


@lru_cache(maxsize=1)
def load_catalog() -> ActionCatalog:
    """Load the action catalog (bundled, or ``TRUSTMESH_CATALOG``), cached."""

    override = catalog_path()
    if override is not None:
        text = override.read_text("utf-8")
    else:
        text = (
            resources.files("trustmesh.data").joinpath("actions.json").read_text("utf-8")
        )
    return catalog_from_document(json.loads(text))


@lru_cache(maxsize=1)
def load_escalation_actions() -> tuple[str, ...]:
    """The curated escalation-relevant actions (``service:Action``)."""

    text = (
        resources.files("trustmesh.data")
        .joinpath("escalation_annotations.json")
        .read_text("utf-8")
    )
    payload = json.loads(text)
    return tuple(
        f"{service}:{action}"
        for service, actions in payload["escalation_actions"].items()
        for action in actions
    )
