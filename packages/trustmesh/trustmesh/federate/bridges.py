"""Bridge edges that connect a Kubernetes cluster to cloud identities.

Each bridge is a way for one identity to become another across the boundary:

- **EKS IRSA.** A pod's projected service-account token can be exchanged for any
  IAM role whose trust policy accepts the cluster's OIDC provider with that
  service account's ``sub``. The trust is evaluated through the shared condition
  engine for *every* service account of the cluster, not only the annotated
  one: the annotation only tells the webhook which role to use, and anyone who
  runs as a service account can call ``AssumeRoleWithWebIdentity`` directly. A
  trust with no ``sub`` condition therefore lets every service account in.
- **EKS Pod Identity.** An association maps (namespace, service account) to a role
  whose trust allows ``pods.eks.amazonaws.com``.
- **aws-auth and access entries.** An IAM role or user is mapped to a Kubernetes
  username and groups (``system:masters`` or ``AmazonEKSClusterAdminPolicy`` is
  cluster admin). An IAM identity allowed ``eks:CreateAccessEntry`` and
  ``eks:AssociateAccessPolicy`` on the cluster can map itself in as admin.
- **GKE Workload Identity.** A Kubernetes service account acts as the Google
  service account on which its pool member
  ``serviceAccount:PROJECT.svc.id.goog[NS/KSA]`` holds
  ``roles/iam.workloadIdentityUser``.
- **AKS workload identity.** An Azure identity's federated credential trusts the
  cluster issuer and ``system:serviceaccount:NS:KSA`` subject.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from trustmesh.graph.model import IdentityGraph
from trustmesh.ir.edges import EdgeConfidence, EdgeVerb, PermissionEdge, StatementRef
from trustmesh.ir.models import Effect, Environment, Identity, IdentityType, Statement
from trustmesh.k8s.analyze import group_id, sa_id, user_id
from trustmesh.k8s.model import MASTERS, K8sModel
from trustmesh.policy.conditions import evaluate_conditions
from trustmesh.policy.context import RequestContext
from trustmesh.policy.matching import action_match

WEB_IDENTITY = "sts:AssumeRoleWithWebIdentity"
POD_IDENTITY = "eks-auth:AssumeRoleForPodIdentity"
POD_IDENTITY_SERVICE = "Service:pods.eks.amazonaws.com"
IAM_MAPPING = "eks:map-iam-identity"
WORKLOAD_IDENTITY_USER = "roles/iam.workloadIdentityUser"
GKE_ACTION = "iam.workloadIdentityUser"
AKS_ACTION = "azure:federated-credential"
ROLE_ARN_ANNOTATION = "eks.amazonaws.com/role-arn"
GKE_ANNOTATION = "iam.gke.io/gcp-service-account"


@dataclass
class Bridges:
    """The bridge edges found, and a count per kind (for the CLI summary)."""

    found: list[tuple[str, PermissionEdge]] = field(default_factory=list)

    def add(self, kind: str, edge: PermissionEdge) -> None:
        self.found.append((kind, edge))

    def keep(self, predicate: Callable[[PermissionEdge], bool]) -> None:
        """Drop the bridges ``predicate`` rejects (endpoints missing, admin source)."""

        self.found = [(kind, edge) for kind, edge in self.found if predicate(edge)]

    @property
    def edges(self) -> list[PermissionEdge]:
        return [edge for _, edge in self.found]

    @property
    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for kind, _ in self.found:
            counts[kind] = counts.get(kind, 0) + 1
        return counts


def _normalize_issuer(issuer: str) -> str:
    return issuer.removeprefix("https://").rstrip("/")


def _subject(namespace: str, name: str) -> str:
    return f"system:serviceaccount:{namespace}:{name}"


def _oidc_issuer(principal: str) -> str | None:
    """The issuer of a ``Federated:...:oidc-provider/<issuer>`` principal."""

    if not principal.startswith("Federated:"):
        return None
    arn = principal.split(":", 1)[1]
    marker = ":oidc-provider/"
    if marker not in arn:
        return None
    return _normalize_issuer(arn.split(marker, 1)[1])


def _allows(statement: Statement, action: str) -> bool:
    if any(action_match(pattern, action) for pattern in statement.not_actions):
        return False
    if statement.not_actions and not statement.actions:
        return True
    return any(action_match(pattern, action) for pattern in statement.actions)


def _trust_outcome(
    role: Identity,
    action: str,
    principal_ok: Any,
    context: RequestContext,
) -> tuple[Statement, tuple[str, ...]] | None:
    """The Allow trust statement that admits the caller, unless a Deny applies."""

    allowed: tuple[Statement, tuple[str, ...]] | None = None
    deny_gates: list[str] = []
    for statement in role.trust_policy:
        if not _allows(statement, action):
            continue
        if not any(principal_ok(p) for p in statement.principals):
            continue
        result = evaluate_conditions(statement.conditions, context)
        if result.blocked:
            continue
        if statement.effect is Effect.DENY:
            if not result.unproven:
                return None
            # A deny that might apply gates the edge on its conditions.
            deny_gates.extend(result.unproven)
            continue
        if allowed is None or (allowed[1] and not result.unproven):
            allowed = (statement, result.unproven)
    if allowed is None:
        return None
    statement, unproven = allowed
    return statement, tuple(dict.fromkeys([*unproven, *deny_gates]))


def _trust_edge(
    src: str,
    role: Identity,
    action: str,
    found: tuple[Statement, tuple[str, ...]],
    extra_gates: Iterable[str] = (),
) -> PermissionEdge:
    statement, unproven = found
    gates = [*unproven, *extra_gates]
    return PermissionEdge(
        src=src,
        dst=role.identity_id,
        verb=EdgeVerb.CAN_ASSUME,
        action=action,
        confidence=EdgeConfidence.CONDITIONAL if gates else EdgeConfidence.PROVEN,
        granted_by=[
            StatementRef(
                policy_id=f"{role.identity_id}::trust",
                sid=statement.sid or "trust",
                kind="trust",
            )
        ],
        gating_conditions=gates,
    )


def _roles(env: Environment) -> list[Identity]:
    return [i for i in env.identities if i.type is IdentityType.ROLE]


def irsa_edges(model: K8sModel, env: Environment, bridges: Bridges) -> None:
    issuer = model.oidc_issuer
    for (namespace, name), account in sorted(model.service_accounts.items()):
        src = sa_id(model.cluster, namespace, name)
        context = RequestContext(
            {
                f"{issuer}:sub": (_subject(namespace, name),),
                f"{issuer}:aud": ("sts.amazonaws.com",),
            }
        )
        annotated = account.annotation(ROLE_ARN_ANNOTATION)
        for role in _roles(env):
            if issuer:
                found = _trust_outcome(
                    role, WEB_IDENTITY, lambda p: _oidc_issuer(p) == issuer, context
                )
                if found is not None:
                    bridges.add("irsa", _trust_edge(src, role, WEB_IDENTITY, found))
            elif annotated == role.identity_id:
                # Without the cluster's issuer, the provider cannot be matched;
                # the annotated role is the best evidence, and stays unproven.
                found = _trust_outcome(
                    role,
                    WEB_IDENTITY,
                    lambda p: _oidc_issuer(p) is not None,
                    RequestContext(),
                )
                if found is not None:
                    bridges.add(
                        "irsa",
                        _trust_edge(
                            src,
                            role,
                            WEB_IDENTITY,
                            found,
                            ["cluster OIDC issuer unknown (add cluster.oidc_issuer)"],
                        ),
                    )


def pod_identity_edges(model: K8sModel, env: Environment, bridges: Bridges) -> None:
    roles = {r.identity_id: r for r in _roles(env)}
    for namespace, name, role_arn in model.pod_identity:
        role = roles.get(role_arn)
        if role is None:
            continue
        found = _trust_outcome(
            role, "sts:AssumeRole", lambda p: p == POD_IDENTITY_SERVICE, RequestContext()
        )
        if found is not None:
            src = sa_id(model.cluster, namespace, name)
            bridges.add("pod-identity", _trust_edge(src, role, POD_IDENTITY, found))


def iam_mapping_edges(
    model: K8sModel, env: Environment, graph: IdentityGraph, bridges: Bridges
) -> None:
    from trustmesh.policy.evaluator import evaluate

    for arn, (username, _) in sorted(model.iam_mappings.items()):
        dst = user_id(model.cluster, username)
        if arn in graph.nodes and dst in graph.nodes:
            bridges.add(
                "iam-mapping",
                PermissionEdge(
                    src=arn,
                    dst=dst,
                    verb=EdgeVerb.CAN_ASSUME,
                    action=IAM_MAPPING,
                    granted_by=[
                        StatementRef(
                            policy_id=f"k8s:{model.cluster}:aws-auth",
                            sid=arn,
                            kind="k8s-rbac",
                        )
                    ],
                ),
            )
    cluster_arn = model.arn
    if not cluster_arn:
        return
    masters = group_id(model.cluster, MASTERS)
    for identity in env.identities:
        if identity.type not in (IdentityType.USER, IdentityType.ROLE):
            continue
        create = evaluate(env, identity, "eks:CreateAccessEntry", cluster_arn)
        associate = evaluate(env, identity, "eks:AssociateAccessPolicy", cluster_arn)
        if not (create.allowed and associate.allowed):
            continue
        gates = [*create.unproven_conditions, *associate.unproven_conditions]
        bridges.add(
            "access-entry",
            PermissionEdge(
                src=identity.identity_id,
                dst=masters,
                verb=EdgeVerb.CAN_ASSUME,
                action="eks:CreateAccessEntry+AssociateAccessPolicy",
                confidence=(
                    EdgeConfidence.CONDITIONAL
                    if gates or create.conditional or associate.conditional
                    else EdgeConfidence.PROVEN
                ),
                granted_by=list(create.allow_refs) + list(associate.allow_refs),
                gating_conditions=gates,
            ),
        )


def _gcp_sa_targets(binding: dict[str, Any], service_accounts: set[str]) -> list[str]:
    from trustmesh.gcp.iam import binding_email

    email = binding_email(binding.get("resource"))
    if email is not None:
        return [email]
    return sorted(service_accounts)  # a project-level binding covers every SA


def gke_edges(model: K8sModel, export: dict[str, Any], bridges: Bridges) -> None:
    project = model.project or str(
        export.get("project_id") or export.get("project") or ""
    )
    if not project:
        return
    pool = f"{project}.svc.id.goog"
    service_accounts = {
        str(sa.get("email") if isinstance(sa, dict) else sa)
        for sa in export.get("service_accounts", [])
    }
    for binding in export.get("bindings", []):
        if str(binding.get("role")) != WORKLOAD_IDENTITY_USER:
            continue
        for member in binding.get("members", []):
            text = str(member)
            prefix = f"serviceAccount:{pool}["
            if not text.startswith(prefix) or not text.endswith("]"):
                continue
            namespace, _, name = text[len(prefix) : -1].partition("/")
            if (namespace, name) not in model.service_accounts:
                continue
            for email in _gcp_sa_targets(binding, service_accounts):
                bridges.add(
                    "gke-workload-identity",
                    PermissionEdge(
                        src=sa_id(model.cluster, namespace, name),
                        dst=f"serviceAccount:{email}",
                        verb=EdgeVerb.CAN_ASSUME,
                        action=GKE_ACTION,
                        granted_by=[
                            StatementRef(
                                policy_id=str(binding.get("resource") or "project"),
                                sid=WORKLOAD_IDENTITY_USER,
                                kind="gcp-binding",
                            )
                        ],
                    ),
                )


def aks_edges(model: K8sModel, export: dict[str, Any], bridges: Bridges) -> None:
    issuer = model.oidc_issuer
    if not issuer:
        return
    for credential in export.get("federated_credentials", []):
        if _normalize_issuer(str(credential.get("issuer", ""))) != issuer:
            continue
        subject = str(credential.get("subject", ""))
        prefix = "system:serviceaccount:"
        if not subject.startswith(prefix):
            continue
        namespace, _, name = subject[len(prefix) :].partition(":")
        if (namespace, name) not in model.service_accounts:
            continue
        identity = str(credential.get("identity_id", ""))
        bridges.add(
            "aks-workload-identity",
            PermissionEdge(
                src=sa_id(model.cluster, namespace, name),
                dst=identity,
                verb=EdgeVerb.CAN_ASSUME,
                action=AKS_ACTION,
                granted_by=[
                    StatementRef(
                        policy_id=identity,
                        sid=str(credential.get("name") or subject),
                        kind="azure-federated-credential",
                    )
                ],
            ),
        )
