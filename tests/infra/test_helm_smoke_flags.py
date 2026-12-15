"""scripts/helm_smoke.py passes each tool its own context flag."""

from __future__ import annotations

from scripts.helm_smoke import Cluster


def test_context_flag_per_tool() -> None:
    # helm calls it --kube-context; kubectl calls it --context.
    cluster = Cluster(None, "kind-chart-testing")
    assert cluster.base["kubectl"] == ["--context", "kind-chart-testing"]
    assert cluster.base["helm"] == ["--kube-context", "kind-chart-testing"]


def test_kubeconfig_goes_to_both_tools() -> None:
    cluster = Cluster("kube.yaml", "ctx")
    assert cluster.base["kubectl"] == ["--kubeconfig", "kube.yaml", "--context", "ctx"]
    assert cluster.base["helm"] == ["--kubeconfig", "kube.yaml", "--kube-context", "ctx"]
