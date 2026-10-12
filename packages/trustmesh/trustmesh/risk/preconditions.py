"""Classify the unproven conditions that gate a finding by exploitability.

An escalation gated only by conditions an attacker can satisfy from their own
position (a spoofable ``aws:UserAgent``, a request tag they set, plain HTTPS) is
effectively open. One gated by a real barrier (MFA, a shared ``sts:ExternalId``,
a source-IP allow list, an org boundary that did not resolve) is far less likely
to be exploitable. Separating the two is what lets risk ranking reflect how
reachable a path actually is, not just how damaging it would be if reached.

The gating strings are produced by :func:`trustmesh.policy.conditions._describe`
as ``"<Operator> <key> in [<values>] (<outcome>)"``, so the operator and key are
the first two whitespace-separated tokens.
"""

from __future__ import annotations

from dataclasses import dataclass

from trustmesh.reach.model import EscalationPath


@dataclass(frozen=True)
class Precondition:
    """One unproven condition that gates an edge in a path."""

    operator: str
    key: str
    category: str
    attacker_controllable: bool


# Category and whether an attacker can usually satisfy the key from their own
# position. The lookup is by the lowercased condition key.
_CONTROLLABLE: dict[str, tuple[str, bool]] = {
    "aws:useragent": ("client-attribute", True),
    "aws:referer": ("client-attribute", True),
    "aws:securetransport": ("transport", True),
    "aws:requesttag": ("request-tag", True),
    "aws:tagkeys": ("request-tag", True),
    "aws:sourceip": ("network", False),
    "aws:sourcevpc": ("network", False),
    "aws:sourcevpce": ("network", False),
    "aws:vpcsourceip": ("network", False),
    "aws:multifactorauthpresent": ("mfa", False),
    "aws:multifactorauthage": ("mfa", False),
    "sts:externalid": ("shared-secret", False),
    "aws:principalorgid": ("org-boundary", False),
    "aws:resourceorgid": ("org-boundary", False),
    "aws:principalorgpaths": ("org-boundary", False),
    "aws:currenttime": ("time-window", False),
    "aws:epochtime": ("time-window", False),
    "aws:tokenissuetime": ("time-window", False),
    "aws:principalarn": ("principal-identity", False),
    "aws:principalaccount": ("principal-identity", False),
    "aws:userid": ("principal-identity", False),
    "aws:username": ("principal-identity", False),
}


def classify_key(key: str) -> tuple[str, bool]:
    """Return ``(category, attacker_controllable)`` for a condition key."""

    lowered = key.lower()
    if lowered in _CONTROLLABLE:
        return _CONTROLLABLE[lowered]
    # Tag conditions are keyed as aws:RequestTag/<name> or aws:ResourceTag/<name>.
    if lowered.startswith("aws:requesttag/") or lowered.startswith("aws:tagkeys"):
        return "request-tag", True
    if lowered.startswith("aws:resourcetag/"):
        return "resource-tag", False
    return "unknown", False


def _parse_gating(gating: str) -> Precondition | None:
    tokens = gating.split()
    if len(tokens) < 2:
        return None
    operator, key = tokens[0], tokens[1]
    category, controllable = classify_key(key)
    # An operator TrustMesh cannot evaluate is never assumed exploitable.
    if gating.rstrip().endswith("(unsupported)"):
        controllable = False
    return Precondition(
        operator=operator,
        key=key,
        category=category,
        attacker_controllable=controllable,
    )


def preconditions_for(path: EscalationPath) -> list[Precondition]:
    """Collect the distinct unproven preconditions gating a path, in order."""

    found: list[Precondition] = []
    seen: set[tuple[str, str]] = set()
    for edge in path.edges:
        for gating in edge.gating_conditions:
            precondition = _parse_gating(gating)
            if precondition is None:
                continue
            marker = (precondition.operator, precondition.key)
            if marker in seen:
                continue
            seen.add(marker)
            found.append(precondition)
    return found
