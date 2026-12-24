"""The SDK-backed readers for GCP, Azure and Kubernetes, against fake client modules.

No cloud or cluster is reached: each test installs stand-in modules for the
optional SDKs in ``sys.modules`` and checks which calls the reader makes.
"""

from __future__ import annotations

import sys
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from trustmesh.ingest import live_k8s
from trustmesh.ingest.live_azure import SdkAzureReader, ingest_azure_live
from trustmesh.ingest.live_gcp import SdkGcpReader, ingest_gcp_live


def _module(name: str, **attrs: Any) -> ModuleType:
    module = ModuleType(name)
    for key, value in attrs.items():
        setattr(module, key, value)
    return module


class NotFound(Exception):
    pass


def _policy(*bindings: tuple[str, list[str]]) -> Any:
    return SimpleNamespace(
        bindings=[SimpleNamespace(role=r, members=m) for r, m in bindings]
    )


@pytest.fixture
def google(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    calls: dict[str, Any] = {"policy": [], "roles": None}

    class ProjectsClient:
        def get_iam_policy(self, request: Any) -> Any:
            calls["policy"].append(("projects", request.resource))
            return _policy(("roles/viewer", ["user:a@example.com"]))

    class IAMClient:
        def list_service_accounts(self, name: str) -> Any:
            # A pager: iterating it yields every page's accounts.
            return iter(
                [SimpleNamespace(email="ci@p.iam"), SimpleNamespace(email="gone@p.iam")]
            )

        def get_iam_policy(self, request: Any) -> Any:
            calls["policy"].append(("iam", request.resource))
            if "gone@" in request.resource:
                raise NotFound(request.resource)
            return _policy(
                ("roles/iam.serviceAccountTokenCreator", ["user:a@example.com"])
            )

        def list_roles(self, request: Any) -> Any:
            calls["roles"] = request
            return [
                SimpleNamespace(
                    name="projects/p/roles/escalate",
                    included_permissions=["iam.roles.update"],
                )
            ]

    iam_admin = _module(
        "google.cloud.iam_admin_v1",
        IAMClient=IAMClient,
        ListRolesRequest=lambda **kw: SimpleNamespace(**kw),
        RoleView=SimpleNamespace(FULL="FULL"),
    )
    cloud = _module(
        "google.cloud",
        iam_admin_v1=iam_admin,
        resourcemanager_v3=_module(
            "google.cloud.resourcemanager_v3", ProjectsClient=ProjectsClient
        ),
    )
    pb2 = _module(
        "google.iam.v1.iam_policy_pb2",
        GetIamPolicyRequest=lambda resource: SimpleNamespace(resource=resource),
    )
    monkeypatch.setitem(sys.modules, "google.cloud", cloud)
    monkeypatch.setitem(sys.modules, "google.cloud.iam_admin_v1", iam_admin)
    monkeypatch.setitem(
        sys.modules, "google.cloud.resourcemanager_v3", cloud.resourcemanager_v3
    )
    monkeypatch.setitem(sys.modules, "google.iam", _module("google.iam"))
    monkeypatch.setitem(
        sys.modules, "google.iam.v1", _module("google.iam.v1", iam_policy_pb2=pb2)
    )
    monkeypatch.setitem(sys.modules, "google.iam.v1.iam_policy_pb2", pb2)
    exceptions = _module("google.api_core.exceptions", NotFound=NotFound)
    monkeypatch.setitem(
        sys.modules, "google.api_core", _module("google.api_core", exceptions=exceptions)
    )
    monkeypatch.setitem(sys.modules, "google.api_core.exceptions", exceptions)
    return calls


def test_the_gcp_reader_uses_the_iam_api_for_service_account_policies(
    google: dict[str, Any],
) -> None:
    export = ingest_gcp_live("p", reader=SdkGcpReader("p"))
    assert export["service_accounts"] == ["ci@p.iam", "gone@p.iam"]
    assert google["policy"] == [
        ("projects", "projects/p"),
        ("iam", "projects/p/serviceAccounts/ci@p.iam"),
        ("iam", "projects/p/serviceAccounts/gone@p.iam"),
    ]
    assert export["bindings"][1] == {
        "role": "roles/iam.serviceAccountTokenCreator",
        "members": ["user:a@example.com"],
        "resource": "serviceAccount:ci@p.iam",
    }
    assert google["roles"].view == "FULL"
    assert export["role_definitions"] == [
        {"id": "projects/p/roles/escalate", "permissions": ["iam.roles.update"]}
    ]


def test_the_gcp_reader_needs_its_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "google.cloud", None)
    with pytest.raises(ImportError, match="'gcp' extra"):
        SdkGcpReader("p")


def test_the_azure_reader_flattens_permissions(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    class Client:
        def __init__(self, credential: Any, subscription_id: str) -> None:
            seen["credential"] = credential
            self.role_definitions = SimpleNamespace(list=self._definitions)
            self.role_assignments = SimpleNamespace(
                list_for_subscription=self._assignments
            )

        @staticmethod
        def _definitions(scope: str) -> Any:
            seen["scope"] = scope
            perms = [
                SimpleNamespace(
                    actions=["*"],
                    not_actions=None,
                    data_actions=None,
                    not_data_actions=["x"],
                ),
                SimpleNamespace(
                    actions=None,
                    not_actions=["Microsoft.Authorization/*/write"],
                    data_actions=["d"],
                    not_data_actions=None,
                ),
            ]
            return [
                SimpleNamespace(id="rd-1", role_name="Contributor", permissions=perms),
                SimpleNamespace(id="rd-2", role_name="Empty", permissions=None),
            ]

        @staticmethod
        def _assignments() -> Any:
            return [
                SimpleNamespace(
                    principal_id="p1",
                    role_definition_id="rd-1",
                    scope="/subscriptions/s",
                    principal_type="ServicePrincipal",
                ),
                SimpleNamespace(
                    principal_id="p2", role_definition_id="rd-2", scope="/subscriptions/s"
                ),
            ]

    monkeypatch.setitem(sys.modules, "azure", _module("azure"))
    monkeypatch.setitem(
        sys.modules,
        "azure.identity",
        _module("azure.identity", DefaultAzureCredential=lambda: "default-credential"),
    )
    monkeypatch.setitem(sys.modules, "azure.mgmt", _module("azure.mgmt"))
    monkeypatch.setitem(
        sys.modules,
        "azure.mgmt.authorization",
        _module("azure.mgmt.authorization", AuthorizationManagementClient=Client),
    )
    reader = SdkAzureReader("s")
    assert seen["credential"] == "default-credential"
    definitions = reader.role_definitions()
    assert seen["scope"] == "/subscriptions/s"
    assert definitions[0] == {
        "id": "rd-1",
        "name": "Contributor",
        "actions": ["*"],
        "not_actions": ["Microsoft.Authorization/*/write"],
        "data_actions": ["d"],
        "not_data_actions": ["x"],
    }
    assert definitions[1]["actions"] == []
    assignments = reader.role_assignments()
    assert [a["principal_type"] for a in assignments] == ["ServicePrincipal", "User"]
    export = ingest_azure_live("s", reader=reader)
    assert {p["id"] for p in export["principals"]} == {"p1", "p2"}
    SdkAzureReader("s", credential="given")
    assert seen["credential"] == "given"


def test_the_azure_reader_needs_its_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "azure.identity", None)
    with pytest.raises(ImportError, match="'azure' extra"):
        SdkAzureReader("s")


def test_the_kubernetes_client_is_imported_only_with_its_extra(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _module("kubernetes")
    monkeypatch.setitem(sys.modules, "kubernetes", fake)
    assert live_k8s._client_module() is fake
    monkeypatch.setitem(sys.modules, "kubernetes", None)
    with pytest.raises(ImportError, match="'k8s' extra"):
        live_k8s._client_module()
