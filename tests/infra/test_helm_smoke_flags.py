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


def test_port_forward_uses_kubectl_flags_only() -> None:
    from scripts.helm_smoke import port_forward_command

    command = port_forward_command(Cluster("kube.yaml", "ctx"), 18000)
    assert command[:5] == ["kubectl", "--kubeconfig", "kube.yaml", "--context", "ctx"]
    assert "helm" not in command and "--kube-context" not in command
    assert command[-2:] == ["svc/tm-trustmesh", "18000:8000"]


def test_safety_check_uses_the_explicit_context() -> None:
    from scripts.helm_smoke import SAFE_PREFIXES, target_context

    # An explicit context is what runs, whatever the kubeconfig's default is.
    calls: list[tuple[str, ...]] = []

    class Spy(Cluster):
        def kubectl(self, *args: str, **kw: object) -> str:
            calls.append(args)
            return "kind-default\n"

    assert target_context(Spy(None, "prod-eks"), "prod-eks") == "prod-eks"
    assert not "prod-eks".startswith(SAFE_PREFIXES)
    assert calls == []
    assert target_context(Spy("kube.yaml", None), None) == "kind-default"
