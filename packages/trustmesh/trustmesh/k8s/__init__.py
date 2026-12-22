"""Kubernetes RBAC analysis.

A cluster's RBAC is a graph problem of the same shape as IAM: users, groups and
service accounts hold verbs on resources through bindings, and some of those verbs
hand the holder another identity (create a pod that runs as a service account,
mint its token, impersonate a user) or let it grant itself more (bind or escalate
a ClusterRole). This package parses a ``kubectl get -o json`` export, turns those
vectors into the shared :class:`~trustmesh.graph.model.IdentityGraph`, and reuses
the reachability, scoring and narrative engine, so cluster findings look and
score like cloud ones. :mod:`trustmesh.federate` joins a cluster graph to the
AWS, GCP and Azure graphs through workload identity.
"""

from __future__ import annotations

from trustmesh.k8s.analyze import (
    analyze_k8s,
    build_k8s_graph,
    group_id,
    remove_binding,
    sa_id,
    score_k8s,
    user_id,
)
from trustmesh.k8s.model import K8sModel, parse_k8s_export

__all__ = [
    "K8sModel",
    "analyze_k8s",
    "build_k8s_graph",
    "group_id",
    "parse_k8s_export",
    "remove_binding",
    "sa_id",
    "score_k8s",
    "user_id",
]
