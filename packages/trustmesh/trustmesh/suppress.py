"""Suppressions: accepted findings, with an owner, a reason, and an expiry date.

A ``.trustmesh.yml`` (or JSON) file lists findings that a team has looked at and
accepted for now::

    version: 1
    suppressions:
      - fingerprint: 0c1f9e2a...           # one exact finding (stable across runs)
        justification: Break-glass role, reviewed quarterly
        owner: platform-security
        expires: 2027-03-31
      - match:                             # or every finding a rule matches
          source: "arn:aws:iam::*:role/ci-*"
          technique: passrole-lambda
        justification: CI deploys Lambdas; tracked in SEC-142
        owner: ci-team
        expires: 2027-01-15

Each entry names exactly one of ``fingerprint``, ``finding_id``, or ``match``, and
must have a justification, an owner, and an expiry date. Once a suppression
expires it stops applying and its findings are back, with a warning, so nothing
stays hidden by default. ``match`` fields are shell-style globs (``*``, ``?``) and
all given fields must match: ``source``, ``target``, ``technique`` (any of the
path's techniques), and ``kind``.
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Generic, Protocol, TypeVar

import yaml

DEFAULT_FILE = ".trustmesh.yml"
MATCH_FIELDS = ("source", "target", "technique", "kind")
_ENTRY_KEYS = {"fingerprint", "finding_id", "match", "justification", "owner", "expires"}


class SuppressionError(ValueError):
    """The suppressions file is invalid; the message names the entry."""


class PathLike(Protocol):
    """What a suppression is matched against (an EscalationPath fits)."""

    source_id: str
    target_id: str
    technique_ids: tuple[str, ...]

    def finding_id(self) -> str: ...

    def fingerprint(self) -> str: ...


@dataclass(frozen=True)
class Suppression:
    justification: str
    owner: str
    expires: dt.date
    fingerprint: str | None = None
    finding_id: str | None = None
    match: tuple[tuple[str, str], ...] = ()
    index: int = 0

    def expired(self, today: dt.date) -> bool:
        return today > self.expires

    def describe(self) -> str:
        if self.fingerprint:
            return f"fingerprint {self.fingerprint}"
        if self.finding_id:
            return f"finding {self.finding_id}"
        return "match " + ", ".join(f"{k}={v}" for k, v in self.match)

    def matches(self, path: PathLike, kind: str = "") -> bool:
        if self.fingerprint is not None:
            return path.fingerprint() == self.fingerprint
        if self.finding_id is not None:
            return path.finding_id() == self.finding_id
        for key, pattern in self.match:
            if key == "source" and not fnmatchcase(path.source_id, pattern):
                return False
            if key == "target" and not fnmatchcase(path.target_id, pattern):
                return False
            if key == "kind" and not fnmatchcase(kind, pattern):
                return False
            if key == "technique" and not any(
                fnmatchcase(t, pattern) for t in path.technique_ids
            ):
                return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.describe(),
            "justification": self.justification,
            "owner": self.owner,
            "expires": self.expires.isoformat(),
        }


@dataclass
class Suppressions:
    rules: list[Suppression] = field(default_factory=list)
    source: Path | None = None

    def active(self, today: dt.date) -> list[Suppression]:
        return [r for r in self.rules if not r.expired(today)]

    def expired(self, today: dt.date) -> list[Suppression]:
        return [r for r in self.rules if r.expired(today)]

    def find(self, path: PathLike, kind: str, today: dt.date) -> Suppression | None:
        for rule in self.active(today):
            if rule.matches(path, kind):
                return rule
        return None


class _Scored(Protocol):
    @property
    def path(self) -> Any: ...


T = TypeVar("T", bound=_Scored)


@dataclass
class Applied(Generic[T]):
    """Findings split into those still in force and those suppressed."""

    kept: list[T]
    suppressed: list[tuple[T, Suppression]]
    expired: list[Suppression]
    unused: list[Suppression]


def apply(
    items: Sequence[T], suppressions: Suppressions | None, today: dt.date | None = None
) -> Applied[T]:
    """Split scored findings (anything with ``.path``) by the suppressions."""

    today = today or dt.date.today()
    if suppressions is None:
        return Applied(list(items), [], [], [])
    kept: list[T] = []
    suppressed: list[tuple[T, Suppression]] = []
    used: set[int] = set()
    for item in items:
        kind = getattr(getattr(item.path, "kind", ""), "value", "")
        rule = suppressions.find(item.path, kind, today)
        if rule is None:
            kept.append(item)
        else:
            suppressed.append((item, rule))
            used.add(rule.index)
    active = suppressions.active(today)
    return Applied(
        kept,
        suppressed,
        suppressions.expired(today),
        [r for r in active if r.index not in used],
    )


# -- loading --------------------------------------------------------------------


def _date(value: Any, where: str) -> dt.date:
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    if isinstance(value, str):
        try:
            return dt.date.fromisoformat(value.strip())
        except ValueError:
            pass
    raise SuppressionError(
        f"{where}: expires must be a date like 2027-03-31, got {value!r}"
    )


def _text(entry: dict[str, Any], key: str, where: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise SuppressionError(f"{where}: {key} is required and must be non-empty text")
    return value.strip()


def parse(data: Any, source: Path | None = None) -> Suppressions:
    """Validate a parsed suppressions document."""

    name = str(source) if source else "suppressions"
    if data is None:
        return Suppressions([], source)
    if not isinstance(data, dict):
        raise SuppressionError(f"{name}: expected a mapping with a 'suppressions' list")
    unknown = set(data) - {"version", "suppressions"}
    if unknown:
        raise SuppressionError(
            f"{name}: unknown top-level keys: {', '.join(sorted(unknown))}"
        )
    if data.get("version", 1) != 1:
        raise SuppressionError(
            f"{name}: unsupported version {data.get('version')!r} (use 1)"
        )
    entries = data.get("suppressions")
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        raise SuppressionError(f"{name}: 'suppressions' must be a list")

    rules: list[Suppression] = []
    for i, entry in enumerate(entries, 1):
        where = f"{name}: suppression {i}"
        if not isinstance(entry, dict):
            raise SuppressionError(f"{where}: must be a mapping")
        unknown = set(entry) - _ENTRY_KEYS
        if unknown:
            raise SuppressionError(f"{where}: unknown keys: {', '.join(sorted(unknown))}")
        targets = [k for k in ("fingerprint", "finding_id", "match") if k in entry]
        if len(targets) != 1:
            raise SuppressionError(
                f"{where}: give exactly one of fingerprint, finding_id, or match"
            )
        match: tuple[tuple[str, str], ...] = ()
        if "match" in entry:
            raw = entry["match"]
            if not isinstance(raw, dict) or not raw:
                raise SuppressionError(f"{where}: match must be a non-empty mapping")
            bad = set(raw) - set(MATCH_FIELDS)
            if bad:
                raise SuppressionError(
                    f"{where}: match supports {', '.join(MATCH_FIELDS)}; not {', '.join(sorted(bad))}"
                )
            if any(not isinstance(v, str) or not v for v in raw.values()):
                raise SuppressionError(f"{where}: match values must be non-empty text")
            if all(v.strip("*") == "" for v in raw.values()):
                raise SuppressionError(
                    f"{where}: a match of only wildcards would hide everything"
                )
            match = tuple(sorted((str(k), str(v)) for k, v in raw.items()))
        fingerprint = entry.get("fingerprint")
        finding_id = entry.get("finding_id")
        for key, value in (("fingerprint", fingerprint), ("finding_id", finding_id)):
            if key in entry and (not isinstance(value, str) or not value.strip()):
                raise SuppressionError(f"{where}: {key} must be non-empty text")
        rules.append(
            Suppression(
                justification=_text(entry, "justification", where),
                owner=_text(entry, "owner", where),
                expires=_date(entry.get("expires"), where),
                fingerprint=fingerprint.strip().lower()
                if isinstance(fingerprint, str)
                else None,
                finding_id=finding_id.strip() if isinstance(finding_id, str) else None,
                match=match,
                index=i,
            )
        )
    return Suppressions(rules, source)


def load(path: Path) -> Suppressions:
    try:
        text = path.read_text("utf-8")
    except FileNotFoundError:
        raise SuppressionError(f"no such suppressions file: {path}") from None
    try:
        data = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
    except (yaml.YAMLError, json.JSONDecodeError) as exc:
        raise SuppressionError(f"{path}: not valid YAML or JSON: {exc}") from None
    return parse(data, path)


def discover(
    explicit: Path | None, disabled: bool, cwd: Path | None = None
) -> Suppressions | None:
    """The suppressions to use: an explicit file, else ``.trustmesh.yml`` here."""

    if disabled:
        return None
    if explicit is not None:
        return load(explicit)
    default = (cwd or Path.cwd()) / DEFAULT_FILE
    return load(default) if default.is_file() else None


def summarize(applied: Applied[Any]) -> Iterable[str]:
    """Plain lines describing what was suppressed and what expired."""

    if applied.suppressed:
        yield f"{len(applied.suppressed)} finding(s) suppressed:"
        for item, rule in applied.suppressed:
            yield (
                f"  {item.path.finding_id()} by {rule.describe()} "
                f"(owner {rule.owner}, expires {rule.expires.isoformat()}): {rule.justification}"
            )
    for rule in applied.expired:
        yield (
            f"suppression expired on {rule.expires.isoformat()} and no longer applies: "
            f"{rule.describe()} (owner {rule.owner})"
        )
    for rule in applied.unused:
        yield f"suppression matched nothing: {rule.describe()} (owner {rule.owner})"
