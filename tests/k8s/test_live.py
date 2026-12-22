"""Live cluster ingestion against a fake ``kubernetes`` client (no cluster is touched)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from typer.testing import CliRunner

from tests.k8s.build import (
    CLUSTER_ADMIN,
    binding,
    cluster_binding,
    role,
    rule,
    service_account,
    subject,
    token_secret,
)
from trustmesh.cli.main import app
from trustmesh.ingest import live_k8s
from trustmesh.ingest.live_k8s import ingest_k8s_live


class _ApiClient:
    def sanitize_for_serialization(self, response: Any) -> Any:
        return json.loads(json.dumps(response))


class _Fake:
    """Records calls; answers each list call with canned objects."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.loaded: dict[str, Any] = {}
        objects = {
            "list_cluster_role": [CLUSTER_ADMIN],
            "list_cluster_role_binding": [
                cluster_binding(
                    "admins", "cluster-admin", subject("ServiceAccount", "admin", "apps")
                )
            ],
            "list_role_for_all_namespaces": [
                role("apps", "pods", rule(["pods"], ["create"]))
            ],
            "list_role_binding_for_all_namespaces": [
                binding("apps", "dev-pods", "pods", subject("User", "dev"))
            ],
            "list_service_account_for_all_namespaces": [service_account("apps", "admin")],
            "list_pod_for_all_namespaces": [],
            "list_namespaced_config_map": [],
            "list_secret_for_all_namespaces": [token_secret("apps", "t", "admin")],
        }

        def lister(name: str) -> Any:
            def call(*args: Any, **kwargs: Any) -> dict[str, Any]:
                self.calls.append((name, kwargs))
                # The real client omits ``kind`` on list items.
                return {
                    "items": [
                        {k: v for k, v in o.items() if k != "kind"} for o in objects[name]
                    ]
                }

            return call

        api = SimpleNamespace(**{name: lister(name) for name in objects})

        def new_client_from_config(config_file: str, context: str) -> _ApiClient:
            self.loaded = {"config_file": config_file, "context": context}
            return _ApiClient()

        self.config = SimpleNamespace(new_client_from_config=new_client_from_config)
        self.client = SimpleNamespace(
            CoreV1Api=lambda _c: api, RbacAuthorizationV1Api=lambda _c: api
        )


def test_ingest_uses_the_named_context_and_drops_secret_data() -> None:
    fake = _Fake()
    export = ingest_k8s_live(
        "kube.yaml", "staging", include_token_secrets=True, kubernetes=fake
    )
    assert fake.loaded == {"config_file": "kube.yaml", "context": "staging"}
    assert export["cluster"] == {"name": "staging"}
    kinds = [i["kind"] for i in export["items"]]
    assert {
        "ClusterRole",
        "ClusterRoleBinding",
        "Role",
        "RoleBinding",
        "ServiceAccount",
        "Secret",
    } <= set(kinds)
    secret = next(i for i in export["items"] if i["kind"] == "Secret")
    assert "data" not in secret
    calls = dict(fake.calls)
    assert calls["list_secret_for_all_namespaces"] == {
        "field_selector": "type=kubernetes.io/service-account-token"
    }
    assert calls["list_namespaced_config_map"] == {
        "field_selector": "metadata.name=aws-auth"
    }
    # Read-only: every call is a list.
    assert all(name.startswith("list_") for name, _ in fake.calls)


def test_secrets_are_skipped_by_default_and_both_names_are_required() -> None:
    fake = _Fake()
    ingest_k8s_live("kube.yaml", "staging", kubernetes=fake)
    assert "list_secret_for_all_namespaces" not in dict(fake.calls)
    with pytest.raises(ValueError, match="both"):
        ingest_k8s_live("kube.yaml", "", kubernetes=fake)


def test_cli_ingest_k8s(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _Fake()
    monkeypatch.setattr(live_k8s, "_client_module", lambda: fake)
    kubeconfig = tmp_path / "kubeconfig"
    kubeconfig.write_text("apiVersion: v1\n", encoding="utf-8")
    out = tmp_path / "cluster.json"
    result = CliRunner().invoke(
        app,
        [
            "ingest",
            "k8s",
            "--kubeconfig",
            str(kubeconfig),
            "--context",
            "staging",
            "--oidc-issuer",
            "https://oidc.example/id/1",
            "--cluster-arn",
            "arn:aws:eks:us-east-1:1:cluster/staging",
            "--out",
            str(out),
            "--analyze",
        ],
        env={"COLUMNS": "200", "NO_COLOR": "1"},
    )
    assert result.exit_code == 0, result.output
    assert "1 Kubernetes escalation findings" in result.output
    cluster = json.loads(out.read_text("utf-8"))["cluster"]
    assert cluster == {
        "name": "staging",
        "oidc_issuer": "https://oidc.example/id/1",
        "arn": "arn:aws:eks:us-east-1:1:cluster/staging",
        "provider": "eks",
    }


def test_cli_ingest_k8s_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    missing = runner.invoke(
        app, ["ingest", "k8s", "--kubeconfig", str(tmp_path / "none"), "--context", "x"]
    )
    assert missing.exit_code == 2 and "kubeconfig not found" in missing.output
    no_context = runner.invoke(
        app, ["ingest", "k8s", "--kubeconfig", str(tmp_path / "none")]
    )
    assert no_context.exit_code == 2
    kubeconfig = tmp_path / "kubeconfig"
    kubeconfig.write_text("x", encoding="utf-8")

    def broken() -> Any:
        raise ImportError("live Kubernetes ingestion needs the 'k8s' extra")

    monkeypatch.setattr(live_k8s, "_client_module", broken)
    result = runner.invoke(
        app, ["ingest", "k8s", "--kubeconfig", str(kubeconfig), "--context", "x"]
    )
    assert result.exit_code == 2 and "k8s" in result.output

    def failing() -> Any:
        fake = _Fake()

        def refuse(config_file: str, context: str) -> Any:
            raise RuntimeError("context not found")

        fake.config = SimpleNamespace(new_client_from_config=refuse)
        return fake

    monkeypatch.setattr(live_k8s, "_client_module", failing)
    result = runner.invoke(
        app, ["ingest", "k8s", "--kubeconfig", str(kubeconfig), "--context", "x"]
    )
    assert result.exit_code == 2 and "could not read the cluster" in result.output
