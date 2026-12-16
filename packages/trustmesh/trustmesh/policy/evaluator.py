"""The IAM policy evaluator: the correctness-critical core.

Given an environment, a principal, a requested action, a target resource, and a
request context, :func:`evaluate` returns a :class:`Decision` that follows AWS's
documented evaluation order:

1. An explicit ``Deny`` that definitively applies wins over everything.
2. Otherwise access requires an ``Allow``. For a same-account request either an
   identity-based allow or a resource-based allow suffices. For a cross-account
   request both are required.
3. A permission boundary, if attached, can only remove access: the request must
   also be allowed within the boundary.
4. Service control policies (SCPs) can only remove access. They are evaluated
   per level of the organization (root, each OU, the account): at every level
   some SCP must allow the action. A deny in any SCP wins. SCPs do not apply to
   principals in the management account.
5. Resource control policies (RCPs) are the resource-side twin: for requests to a
   resource in an account they cover (and a service that supports RCPs), every
   level must allow and a deny anywhere wins. They do not apply to resources in
   the management account.

Conditions are handled honestly. A ``Deny`` blocks only when its conditions are
proven to apply; a ``Deny`` gated by an unprovable condition is reported but does
not suppress a path, so escalations are not hidden. An ``Allow`` whose conditions
cannot be proven yields a conditional decision, which the graph builder records
as a conditional edge.

Every allow carries the exact statement references that granted it, so findings
are explainable down to the ``sid``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from trustmesh.ir.edges import StatementRef
from trustmesh.ir.models import (
    Effect,
    Environment,
    Identity,
    Policy,
    PolicyKind,
    Statement,
)
from trustmesh.policy.conditions import evaluate_conditions
from trustmesh.policy.context import RequestContext
from trustmesh.policy.matching import action_match, arn_match


class DecisionEffect(StrEnum):
    ALLOWED = "allowed"
    EXPLICIT_DENY = "explicit-deny"
    IMPLICIT_DENY = "implicit-deny"


@dataclass(frozen=True)
class Decision:
    """The result of evaluating one (principal, action, resource) request."""

    effect: DecisionEffect
    allow_refs: tuple[StatementRef, ...] = ()
    deny_refs: tuple[StatementRef, ...] = ()
    conditional: bool = False
    unproven_conditions: tuple[str, ...] = ()
    reason: str = ""

    @property
    def allowed(self) -> bool:
        return self.effect is DecisionEffect.ALLOWED


@dataclass
class _ApplicableStatement:
    statement: Statement
    policy_id: str
    kind: PolicyKind
    resource_based: bool
    conditional: bool = False
    unproven: tuple[str, ...] = field(default_factory=tuple)

    def ref(self) -> StatementRef:
        return StatementRef(
            policy_id=self.policy_id, sid=self.statement.sid, kind=self.kind.value
        )


def evaluate(
    env: Environment,
    principal: Identity,
    action: str,
    resource_arn: str,
    context: RequestContext | None = None,
) -> Decision:
    """Evaluate whether ``principal`` may perform ``action`` on ``resource_arn``."""

    context = context or RequestContext.empty()

    identity_stmts = _collect_identity_statements(env, principal)
    boundary_stmts = _collect_boundary_statements(env, principal)
    scp_levels = _collect_scp_levels(env, principal)
    rcp_levels = _collect_rcp_levels(env, action, resource_arn)
    scp_stmts = [item for level in scp_levels for item in level]
    rcp_stmts = [item for level in rcp_levels for item in level]
    resource_stmts = _collect_resource_statements(env, principal, resource_arn)

    all_stmts = identity_stmts + boundary_stmts + scp_stmts + rcp_stmts + resource_stmts

    # Step 1: explicit deny that definitively applies.
    deny_refs: list[StatementRef] = []
    for item in all_stmts:
        if item.statement.effect is not Effect.DENY:
            continue
        match = _matches(item, action, resource_arn, principal, context)
        if match is None:
            continue
        applies, conditional, _unproven = match
        if applies and not conditional:
            return Decision(
                effect=DecisionEffect.EXPLICIT_DENY,
                deny_refs=(item.ref(),),
                reason=f"explicit deny in {item.kind.value} statement {item.statement.sid}",
            )
        if applies and conditional:
            deny_refs.append(item.ref())

    # Step 2: gather allows per source.
    identity_allow = _first_allow(
        identity_stmts, action, resource_arn, principal, context
    )
    resource_allow = _first_allow(
        resource_stmts, action, resource_arn, principal, context
    )

    same_account = principal.account == _account_of(resource_arn) or not _account_of(
        resource_arn
    )
    if same_account:
        primary = identity_allow or resource_allow
    else:
        # Cross-account: both an identity-based and a resource-based allow are
        # required, so a missing one on either side denies.
        primary = identity_allow if (identity_allow and resource_allow) else None

    if primary is None:
        return Decision(
            effect=DecisionEffect.IMPLICIT_DENY,
            deny_refs=tuple(deny_refs),
            reason="no matching Allow",
        )

    # Step 3: permission boundary must also allow, if one is attached.
    if boundary_stmts:
        boundary_allow = _first_allow(
            boundary_stmts, action, resource_arn, principal, context
        )
        if boundary_allow is None:
            return Decision(
                effect=DecisionEffect.IMPLICIT_DENY,
                deny_refs=tuple(deny_refs),
                reason="blocked by permission boundary",
            )

    # Steps 4 and 5: every level of the SCPs (principal side) and the RCPs
    # (resource side) must allow.
    for levels, name in ((scp_levels, "service"), (rcp_levels, "resource")):
        for depth, level in enumerate(levels):
            if _first_allow(level, action, resource_arn, principal, context) is None:
                return Decision(
                    effect=DecisionEffect.IMPLICIT_DENY,
                    deny_refs=tuple(deny_refs),
                    reason=f"blocked by {name} control policy at level {depth}",
                )

    refs = tuple(a.ref() for a in (identity_allow, resource_allow) if a is not None)
    conditional = any(
        a.conditional for a in (identity_allow, resource_allow) if a is not None
    )
    unproven = tuple(
        u for a in (identity_allow, resource_allow) if a is not None for u in a.unproven
    )
    return Decision(
        effect=DecisionEffect.ALLOWED,
        allow_refs=refs,
        deny_refs=tuple(deny_refs),
        conditional=conditional,
        unproven_conditions=unproven,
        reason="allowed",
    )


def _first_allow(
    items: list[_ApplicableStatement],
    action: str,
    resource_arn: str,
    principal: Identity,
    context: RequestContext,
) -> _ApplicableStatement | None:
    """Return the first Allow statement that applies, preferring proven over conditional."""

    conditional_hit: _ApplicableStatement | None = None
    for item in items:
        if item.statement.effect is not Effect.ALLOW:
            continue
        match = _matches(item, action, resource_arn, principal, context)
        if match is None:
            continue
        applies, conditional, unproven = match
        if not applies:
            continue
        if not conditional:
            item.conditional = False
            item.unproven = ()
            return item
        if conditional_hit is None:
            conditional_hit = _ApplicableStatement(
                statement=item.statement,
                policy_id=item.policy_id,
                kind=item.kind,
                resource_based=item.resource_based,
                conditional=True,
                unproven=unproven,
            )
    return conditional_hit


def _matches(
    item: _ApplicableStatement,
    action: str,
    resource_arn: str,
    principal: Identity,
    context: RequestContext,
) -> tuple[bool, bool, tuple[str, ...]] | None:
    """Return (applies, conditional, unproven) or None if the statement does not apply."""

    stmt = item.statement
    if not _action_applies(stmt, action):
        return None
    if not _resource_applies(stmt, resource_arn):
        return None
    if item.resource_based and not _principal_applies(stmt, principal):
        return None

    result = evaluate_conditions(stmt.conditions, context)
    if result.blocked:
        return None
    return True, result.conditional, result.unproven


def _action_applies(stmt: Statement, action: str) -> bool:
    if stmt.actions:
        return any(action_match(pattern, action) for pattern in stmt.actions)
    if stmt.not_actions:
        return not any(action_match(pattern, action) for pattern in stmt.not_actions)
    return False


def _resource_applies(stmt: Statement, resource_arn: str) -> bool:
    if stmt.resources:
        return any(arn_match(pattern, resource_arn) for pattern in stmt.resources)
    if stmt.not_resources:
        return not any(arn_match(pattern, resource_arn) for pattern in stmt.not_resources)
    # No resource constraint: common in trust and some resource policies, where
    # the resource is implicit. Treat as matching any.
    return True


def _principal_applies(stmt: Statement, principal: Identity) -> bool:
    if stmt.not_principals and _principal_in(stmt.not_principals, principal):
        return False
    if not stmt.principals:
        return False
    return _principal_in(stmt.principals, principal)


def _principal_in(principals: list[str], principal: Identity) -> bool:
    account_root = f"arn:aws:iam::{principal.account}:root"
    for entry in principals:
        if entry == "*":
            return True
        if entry == principal.identity_id:
            return True
        if entry == account_root:
            return True
    return False


def identity_allow_resources(
    env: Environment, principal: Identity, action: str
) -> tuple[bool, set[str], list[str]]:
    """Summarize which resources a principal's identity-based Allows target.

    Returns ``(broad, concrete, wildcards)`` for the given action across the
    principal's own and group policies:

    - ``broad`` is True if any matching Allow uses ``Resource: "*"``, an empty
      resource, or ``NotResource`` (so it effectively targets everything),
    - ``concrete`` is the set of literal ARNs named,
    - ``wildcards`` is the list of ARN patterns that contain wildcards.

    The graph builder uses this to generate only plausible edge targets instead
    of testing every principal against every other node, which keeps graph
    construction near-linear on realistic, sparse policies. Correctness is
    unaffected: each candidate is still confirmed with a full ``evaluate`` call.
    """

    broad = False
    concrete: set[str] = set()
    wildcards: list[str] = []
    for item in _collect_identity_statements(env, principal):
        stmt = item.statement
        if stmt.effect is not Effect.ALLOW or not _action_applies(stmt, action):
            continue
        if stmt.not_resources or not stmt.resources:
            broad = True
            continue
        for resource in stmt.resources:
            if resource == "*":
                broad = True
            elif "*" in resource or "?" in resource:
                wildcards.append(resource)
            else:
                concrete.add(resource)
    return broad, concrete, wildcards


def _collect_identity_statements(
    env: Environment, principal: Identity
) -> list[_ApplicableStatement]:
    items: list[_ApplicableStatement] = []
    _append_identity_own_statements(env, principal, items)
    for group_id in principal.group_ids:
        group = env.identity_by_id(group_id)
        if group is not None:
            _append_identity_own_statements(env, group, items)
    return items


def _append_identity_own_statements(
    env: Environment, identity: Identity, items: list[_ApplicableStatement]
) -> None:
    for inline in identity.inline_policies:
        for stmt in inline.statements:
            items.append(
                _ApplicableStatement(
                    statement=stmt,
                    policy_id=f"{identity.identity_id}::{inline.name}",
                    kind=PolicyKind.INLINE,
                    resource_based=False,
                )
            )
    for policy_id in identity.attached_policy_ids:
        policy = env.policies.get(policy_id)
        if policy is None:
            continue
        _append_policy_statements(policy, items, resource_based=False)


def _collect_boundary_statements(
    env: Environment, principal: Identity
) -> list[_ApplicableStatement]:
    if principal.permission_boundary_id is None:
        return []
    policy = env.policies.get(principal.permission_boundary_id)
    if policy is None:
        return []
    items: list[_ApplicableStatement] = []
    _append_policy_statements(policy, items, resource_based=False)
    return items


# Services whose requests resource control policies govern.
RCP_SERVICES = frozenset({"s3", "sts", "sqs", "secretsmanager", "kms"})


def _levels(
    env: Environment, ids_per_level: list[list[str]]
) -> list[list[_ApplicableStatement]]:
    """Statements per level. A level whose policies are all unknown is skipped:
    a missing document must not deny everything (the ingest reports it)."""

    out: list[list[_ApplicableStatement]] = []
    for ids in ids_per_level:
        items: list[_ApplicableStatement] = []
        known = False
        for policy_id in ids:
            policy = env.policies.get(policy_id)
            if policy is not None:
                known = True
                _append_policy_statements(policy, items, resource_based=False)
        if known:
            out.append(items)
    return out


def _collect_scp_levels(
    env: Environment, principal: Identity
) -> list[list[_ApplicableStatement]]:
    account = env.account_by_id(principal.account)
    if account is None or account.is_management:
        return []
    return _levels(env, account.effective_scp_levels())


def _collect_rcp_levels(
    env: Environment, action: str, resource_arn: str
) -> list[list[_ApplicableStatement]]:
    service = action.split(":", 1)[0].lower()
    if service not in RCP_SERVICES:
        return []
    # S3 ARNs carry no account id; the resource record does.
    resource = env.resource_by_arn(resource_arn)
    owner = resource.account if resource is not None else _account_of(resource_arn)
    account = env.account_by_id(owner)
    if account is None or account.is_management:
        return []
    return _levels(env, account.rcp_levels)


def _collect_resource_statements(
    env: Environment, principal: Identity, resource_arn: str
) -> list[_ApplicableStatement]:
    resource = env.resource_by_arn(resource_arn)
    if resource is None or resource.resource_policy_id is None:
        return []
    policy = env.policies.get(resource.resource_policy_id)
    if policy is None:
        return []
    items: list[_ApplicableStatement] = []
    _append_policy_statements(policy, items, resource_based=True)
    return items


def _append_policy_statements(
    policy: Policy, items: list[_ApplicableStatement], *, resource_based: bool
) -> None:
    for stmt in policy.statements:
        items.append(
            _ApplicableStatement(
                statement=stmt,
                policy_id=policy.policy_id,
                kind=policy.kind,
                resource_based=resource_based,
            )
        )


def _account_of(arn: str) -> str:
    parts = arn.split(":")
    if len(parts) >= 5:
        return parts[4]
    return ""
