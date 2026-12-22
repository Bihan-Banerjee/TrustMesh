"""Build the identity graph of a Kubernetes cluster and find escalation paths.

Nodes are the cluster's users, groups and service accounts, with ids namespaced
by cluster (``k8s:<cluster>:serviceaccount:<ns>/<name>``) so the graph can be
merged with cloud graphs (see :mod:`trustmesh.federate`). A subject's grants are
its own bindings plus those of its groups: every service account is in
``system:serviceaccounts``, ``system:serviceaccounts:<ns>`` and
``system:authenticated``, and IAM-mapped users are in the groups aws-auth or
their access entry names.

Edges are the escalation vectors:

- create pods (or a workload controller) in a namespace: run as any service
  account in it (``can-run-as``);
- create ``pods/exec``: run as the service account of a running pod there;
- ``nodes/proxy``: the kubelet API, so run as the service account of any pod;
- create ``serviceaccounts/token``: mint a token (``can-create-credential``);
- read secrets: take a legacy service-account token secret; create plus read
  secrets: mint one for any service account in the namespace;
- ``impersonate`` users, groups or service accounts (``can-assume``);
- ``bind`` an admin ClusterRole plus create ClusterRoleBindings, or ``escalate``
  plus update ClusterRoles: grant yourself cluster-admin (a self edge).

Admins are subjects with ``*`` on every resource cluster-wide, and members of
``system:masters``.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from trustmesh.graph.model import GraphNode, IdentityGraph, NodeKind
from trustmesh.ir.edges import EdgeVerb, PermissionEdge, StatementRef
from trustmesh.ir.models import Environment, Identity, IdentityType
from trustmesh.k8s.model import (
    MASTERS,
    RBAC_GROUP,
    Binding,
    K8sModel,
    Rule,
    Subject,
    parse_k8s_export,
)
from trustmesh.reach.model import AnalysisResult
from trustmesh.reach.reachability import find_escalation_paths, find_sensitive_access
from trustmesh.risk.model import ScoredPath
from trustmesh.risk.scoring import score_paths

WORKLOADS: tuple[tuple[str, str], ...] = (
    ("pods", ""),
    ("deployments", "apps"),
    ("replicasets", "apps"),
    ("statefulsets", "apps"),
    ("daemonsets", "apps"),
    ("jobs", "batch"),
    ("cronjobs", "batch"),
    ("replicationcontrollers", ""),
)


def sa_id(cluster: str, namespace: str, name: str) -> str:
    return f"k8s:{cluster}:serviceaccount:{namespace}/{name}"


def user_id(cluster: str, name: str) -> str:
    return f"k8s:{cluster}:user:{name}"


def group_id(cluster: str, name: str) -> str:
    return f"k8s:{cluster}:group:{name}"


@dataclass(frozen=True)
class Grant:
    """One rule a subject holds, through one binding, in one scope."""

    binding: Binding
    rule: Rule
    index: int

    @property
    def scope(self) -> str | None:
        return self.binding.namespace

    def applies(self, namespace: str | None) -> bool:
        if self.scope is None:
            return True
        return namespace is not None and namespace == self.scope

    def ref(self) -> StatementRef:
        role = f"{self.binding.role_kind.lower()}/{self.binding.role_name}"
        return StatementRef(
            policy_id=self.binding.policy_id,
            sid=f"{role}#rule{self.index}",
            kind="k8s-rbac",
        )


@dataclass(frozen=True)
class _Node:
    node_id: str
    kind: str  # serviceaccount, user, group
    name: str
    namespace: str | None = None


class K8sGraphBuilder:
    def __init__(self, model: K8sModel) -> None:
        self.model = model
        self.cluster = model.cluster
        self.nodes: dict[str, _Node] = {}
        self._grants: dict[str, list[Grant]] = defaultdict(list)
        self._collect_nodes()
        self._collect_grants()

    # Nodes and grants

    def _add(self, node: _Node) -> None:
        self.nodes.setdefault(node.node_id, node)

    def _subject_node(self, subject: Subject) -> _Node:
        if subject.kind == "ServiceAccount":
            ns = subject.namespace or "default"
            return _Node(
                sa_id(self.cluster, ns, subject.name), "serviceaccount", subject.name, ns
            )
        if subject.kind == "Group":
            return _Node(group_id(self.cluster, subject.name), "group", subject.name)
        return _Node(user_id(self.cluster, subject.name), "user", subject.name)

    def _collect_nodes(self) -> None:
        for ns, name in sorted(self.model.service_accounts):
            self._add(_Node(sa_id(self.cluster, ns, name), "serviceaccount", name, ns))
        for binding in self.model.bindings:
            for subject in binding.subjects:
                self._add(self._subject_node(subject))
        for username, groups in sorted(self.model.user_groups.items()):
            self._add(_Node(user_id(self.cluster, username), "user", username))
            for group in sorted(groups):
                self._add(_Node(group_id(self.cluster, group), "group", group))
        self._add(_Node(group_id(self.cluster, MASTERS), "group", MASTERS))

    def groups_of(self, node: _Node) -> set[str]:
        if node.kind == "serviceaccount":
            return {
                "system:serviceaccounts",
                f"system:serviceaccounts:{node.namespace}",
                "system:authenticated",
            }
        if node.kind == "user":
            return {*self.model.user_groups.get(node.name, set()), "system:authenticated"}
        return set()

    def _collect_grants(self) -> None:
        direct: dict[str, list[Grant]] = defaultdict(list)
        for binding in self.model.bindings:
            role = self.model.role_for(binding)
            if role is None:
                continue
            for subject in binding.subjects:
                node = self._subject_node(subject)
                for index, rule in enumerate(role.rules):
                    direct[node.node_id].append(Grant(binding, rule, index))
        for node in self.nodes.values():
            grants = list(direct.get(node.node_id, []))
            for group in sorted(self.groups_of(node)):
                grants.extend(direct.get(group_id(self.cluster, group), []))
            self._grants[node.node_id] = grants

    def can(
        self,
        node_id: str,
        verb: str,
        resource: str,
        group: str = "",
        namespace: str | None = None,
        name: str | None = None,
    ) -> list[Grant]:
        """The grants that let ``node_id`` do this (``namespace=None``: cluster-wide)."""

        return [
            g
            for g in self._grants.get(node_id, [])
            if g.applies(namespace) and g.rule.allows(verb, resource, group, name)
        ]

    def is_admin(self, node: _Node) -> bool:
        if node.kind == "group" and node.name == MASTERS:
            return True
        if MASTERS in self.groups_of(node):
            return True
        return bool(self.can(node.node_id, "*", "*", "*"))

    def admin_roles(self) -> list[str]:
        return sorted(
            role.name
            for (kind, _, _), role in self.model.roles.items()
            if kind == "ClusterRole" and any(r.allows("*", "*", "*") for r in role.rules)
        )

    # Edges

    def build(self) -> tuple[IdentityGraph, set[str]]:
        graph = IdentityGraph()
        for node in sorted(self.nodes.values(), key=lambda n: n.node_id):
            attrs = {"type": node.kind, "account": self.cluster, "cloud": "k8s"}
            if node.namespace:
                attrs["namespace"] = node.namespace
            label = f"{node.namespace}/{node.name}" if node.namespace else node.name
            graph.add_node(GraphNode(node.node_id, NodeKind.IDENTITY, label, attrs))
        admin = {n.node_id for n in self.nodes.values() if self.is_admin(n)}
        actors = [
            n
            for n in sorted(self.nodes.values(), key=lambda n: n.node_id)
            if n.node_id not in admin and n.kind != "group"
        ]
        targets = self._impersonation_targets(actors)
        actors.extend(
            n for n in sorted(targets, key=lambda n: n.node_id) if n.node_id not in admin
        )
        for actor in actors:
            for edge in self._edges_from(actor):
                graph.add_edge(edge)
        return graph, admin

    def _impersonation_targets(self, actors: list[_Node]) -> list[_Node]:
        groups = [n for n in self.nodes.values() if n.kind == "group"]
        return [
            g
            for g in groups
            if any(
                self.can(a.node_id, "impersonate", "groups", name=g.name) for a in actors
            )
        ]

    def _sas(self, namespace: str) -> list[_Node]:
        return sorted(
            (
                n
                for n in self.nodes.values()
                if n.kind == "serviceaccount" and n.namespace == namespace
            ),
            key=lambda n: n.node_id,
        )

    def _pod_sas(self, namespace: str | None = None) -> list[_Node]:
        ids = {
            sa_id(self.cluster, p.namespace, p.service_account)
            for p in self.model.pods
            if namespace is None or p.namespace == namespace
        }
        return [self.nodes[i] for i in sorted(ids) if i in self.nodes]

    def _edge(
        self, src: _Node, dst: _Node, verb: EdgeVerb, action: str, grants: list[Grant]
    ) -> PermissionEdge:
        refs = list({(r.policy_id, r.sid): r for r in (g.ref() for g in grants)}.values())
        return PermissionEdge(
            src=src.node_id, dst=dst.node_id, verb=verb, action=action, granted_by=refs
        )

    def _edges_from(self, actor: _Node) -> list[PermissionEdge]:
        edges: list[PermissionEdge] = []
        aid = actor.node_id
        for ns in sorted(self.model.namespaces()):
            edges.extend(self._namespace_edges(actor, ns))
        proxy = self.can(aid, "get", "nodes/proxy") or self.can(
            aid, "create", "nodes/proxy"
        )
        if proxy:
            for sa in self._pod_sas():
                if sa.node_id != aid:
                    edges.append(
                        self._edge(
                            actor, sa, EdgeVerb.CAN_RUN_AS, "k8s:get nodes/proxy", proxy
                        )
                    )
        for target in sorted(self.nodes.values(), key=lambda n: n.node_id):
            if target.node_id == aid or target.kind == "serviceaccount":
                continue
            resource = "users" if target.kind == "user" else "groups"
            grants = self.can(aid, "impersonate", resource, name=target.name)
            if grants:
                edges.append(
                    self._edge(
                        actor,
                        target,
                        EdgeVerb.CAN_ASSUME,
                        f"k8s:impersonate {resource}",
                        grants,
                    )
                )
        edges.extend(self._rbac_edges(actor))
        return edges

    def _namespace_edges(self, actor: _Node, ns: str) -> list[PermissionEdge]:
        aid = actor.node_id
        edges: list[PermissionEdge] = []
        sas = [sa for sa in self._sas(ns) if sa.node_id != aid]
        for resource, group in WORKLOADS:
            grants = self.can(aid, "create", resource, group, ns)
            if grants:
                for sa in sas:
                    edges.append(
                        self._edge(
                            actor,
                            sa,
                            EdgeVerb.CAN_RUN_AS,
                            f"k8s:create {resource}",
                            grants,
                        )
                    )
                break
        exec_grants = self.can(aid, "create", "pods/exec", "", ns) or self.can(
            aid, "get", "pods/exec", "", ns
        )
        if exec_grants:
            for sa in self._pod_sas(ns):
                if sa.node_id != aid:
                    edges.append(
                        self._edge(
                            actor,
                            sa,
                            EdgeVerb.CAN_RUN_AS,
                            "k8s:create pods/exec",
                            exec_grants,
                        )
                    )
        read = self.can(aid, "get", "secrets", "", ns) or self.can(
            aid, "list", "secrets", "", ns
        )
        create = self.can(aid, "create", "secrets", "", ns)
        for sa in sas:
            token = self.can(aid, "create", "serviceaccounts/token", "", ns, name=sa.name)
            if token:
                edges.append(
                    self._edge(
                        actor,
                        sa,
                        EdgeVerb.CAN_CREATE_CREDENTIAL,
                        "k8s:create serviceaccounts/token",
                        token,
                    )
                )
            if read and create:
                edges.append(
                    self._edge(
                        actor,
                        sa,
                        EdgeVerb.CAN_CREATE_CREDENTIAL,
                        "k8s:create secrets+get secrets",
                        [*create, *read],
                    )
                )
            elif read and (ns, sa.name) in self.model.token_secrets:
                edges.append(
                    self._edge(
                        actor, sa, EdgeVerb.CAN_CREATE_CREDENTIAL, "k8s:get secrets", read
                    )
                )
            impersonate = self.can(
                aid, "impersonate", "serviceaccounts", "", ns, name=sa.name
            )
            if impersonate:
                edges.append(
                    self._edge(
                        actor,
                        sa,
                        EdgeVerb.CAN_ASSUME,
                        "k8s:impersonate serviceaccounts",
                        impersonate,
                    )
                )
        return edges

    def _rbac_edges(self, actor: _Node) -> list[PermissionEdge]:
        aid = actor.node_id
        edges: list[PermissionEdge] = []
        create = self.can(aid, "create", "clusterrolebindings", RBAC_GROUP)
        bind: list[Grant] = []
        for role_name in self.admin_roles():
            bind.extend(self.can(aid, "bind", "clusterroles", RBAC_GROUP, name=role_name))
        if create and bind:
            edges.append(
                self._edge(
                    actor,
                    actor,
                    EdgeVerb.CAN_ATTACH_POLICY_TO,
                    "k8s:bind clusterroles+create clusterrolebindings",
                    [*bind, *create],
                )
            )
        escalate = self.can(aid, "escalate", "clusterroles", RBAC_GROUP)
        update = self.can(aid, "update", "clusterroles", RBAC_GROUP) or self.can(
            aid, "patch", "clusterroles", RBAC_GROUP
        )
        if escalate and update:
            edges.append(
                self._edge(
                    actor,
                    actor,
                    EdgeVerb.CAN_ATTACH_POLICY_TO,
                    "k8s:escalate clusterroles+update clusterroles",
                    [*escalate, *update],
                )
            )
        return edges

    # IR

    def environment(self) -> Environment:
        kinds = {
            "serviceaccount": IdentityType.SERVICE,
            "user": IdentityType.USER,
            "group": IdentityType.GROUP,
        }
        identities = [
            Identity(
                identity_id=n.node_id,
                name=f"{n.namespace}/{n.name}" if n.namespace else n.name,
                type=kinds[n.kind],
                account=self.cluster,
            )
            for n in sorted(self.nodes.values(), key=lambda n: n.node_id)
        ]
        return Environment(
            environment_id=f"k8s-{self.cluster}",
            name=f"Kubernetes cluster {self.cluster}",
            identities=identities,
        )


def build_k8s_graph(model: K8sModel) -> tuple[IdentityGraph, set[str], Environment]:
    """The cluster's graph, its admin nodes, and an IR environment for narratives."""

    builder = K8sGraphBuilder(model)
    graph, admin = builder.build()
    return graph, admin, builder.environment()


def _analyze(
    export: Any, cluster: str | None = None
) -> tuple[Environment, IdentityGraph, AnalysisResult, set[str]]:
    model = parse_k8s_export(export, cluster=cluster)
    graph, admin, env = build_k8s_graph(model)
    result = AnalysisResult(
        environment_id=env.environment_id,
        escalation_paths=find_escalation_paths(graph, admin.__contains__),
        sensitive_access=find_sensitive_access(graph, admin.__contains__),
    )
    return env, graph, result, admin


def analyze_k8s(
    export: Any, *, cluster: str | None = None
) -> tuple[Environment, IdentityGraph, AnalysisResult]:
    """Parse and analyze a cluster export; returns the IR env, graph, and result."""

    env, graph, result, _ = _analyze(export, cluster)
    return env, graph, result


def score_k8s(
    export: Any, *, cluster: str | None = None
) -> tuple[AnalysisResult, list[ScoredPath]]:
    """Analyze and score a cluster export, most severe first."""

    env, graph, result, admin = _analyze(export, cluster)
    return result, score_paths(graph, env, result, admin.__contains__)


def remove_binding(export: Any, policy_id: str, sid: str) -> Any:
    """A copy of the export without the binding ``policy_id`` (for remediation)."""

    import copy

    del sid  # a binding is removed whole: it is the unit that grants the role
    kind, _, rest = policy_id.partition("/")
    namespace, _, name = rest.rpartition("/")
    wanted_kind = "ClusterRoleBinding" if kind == "clusterrolebinding" else "RoleBinding"

    def keep(obj: Any) -> bool:
        if not isinstance(obj, dict) or obj.get("kind") != wanted_kind:
            return True
        meta = obj.get("metadata") or {}
        return not (
            str(meta.get("name", "")) == name
            and (
                wanted_kind == "ClusterRoleBinding"
                or str(meta.get("namespace", "")) == namespace
            )
        )

    def walk(value: Any) -> Any:
        if isinstance(value, list):
            return [walk(v) for v in value if keep(v)]
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        return value

    return walk(copy.deepcopy(export))
