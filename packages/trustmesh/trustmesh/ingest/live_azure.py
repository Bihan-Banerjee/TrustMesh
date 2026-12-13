"""Read-only live ingestion from Azure RBAC via the management SDK.

The SDK calls are isolated behind an :class:`AzureReader` seam so the transform
(SDK responses into the export shape the analyzer consumes) is tested with a fake
reader, while the real :class:`SdkAzureReader` uses ``azure-mgmt-authorization``
(the ``azure`` extra) read-only. The output is the same export dict
``trustmesh.azure`` already accepts.
"""

from __future__ import annotations

from typing import Any, Protocol


class AzureReader(Protocol):
    """The read-only Azure RBAC data the ingestor needs."""

    def role_definitions(self) -> list[dict[str, Any]]: ...

    def role_assignments(self) -> list[dict[str, Any]]: ...


class SdkAzureReader:
    """An :class:`AzureReader` backed by ``azure-mgmt-authorization`` (read-only)."""

    def __init__(self, subscription_id: str, credential: Any = None) -> None:
        try:
            from azure.identity import DefaultAzureCredential
            from azure.mgmt.authorization import AuthorizationManagementClient
        except ImportError as exc:  # pragma: no cover - needs the azure extra
            raise ImportError(
                "live Azure ingestion needs the 'azure' extra: pip install 'trustmesh[azure]'"
            ) from exc
        self._scope = f"/subscriptions/{subscription_id}"
        self._client = AuthorizationManagementClient(
            credential or DefaultAzureCredential(), subscription_id
        )

    def role_definitions(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for rd in self._client.role_definitions.list(self._scope):
            actions: list[str] = []
            not_actions: list[str] = []
            data_actions: list[str] = []
            not_data_actions: list[str] = []
            for perm in rd.permissions or []:
                actions += list(perm.actions or [])
                not_actions += list(perm.not_actions or [])
                data_actions += list(perm.data_actions or [])
                not_data_actions += list(perm.not_data_actions or [])
            out.append(
                {
                    "id": rd.id,
                    "name": rd.role_name,
                    "actions": actions,
                    "not_actions": not_actions,
                    "data_actions": data_actions,
                    "not_data_actions": not_data_actions,
                }
            )
        return out

    def role_assignments(self) -> list[dict[str, Any]]:
        return [
            {
                "principal_id": ra.principal_id,
                "role_definition_id": ra.role_definition_id,
                "scope": ra.scope,
                "principal_type": getattr(ra, "principal_type", None) or "User",
            }
            for ra in self._client.role_assignments.list_for_subscription()
        ]


def ingest_azure_live(
    subscription_id: str,
    *,
    reader: AzureReader | None = None,
    credential: Any = None,
) -> dict[str, Any]:
    """Build the Azure export dict from a live subscription (or an injected reader)."""

    reader = reader or SdkAzureReader(subscription_id, credential)
    role_definitions = reader.role_definitions()

    principals: dict[str, dict[str, Any]] = {}
    assignments: list[dict[str, Any]] = []
    for assignment in reader.role_assignments():
        principal_id = str(assignment["principal_id"])
        principals.setdefault(
            principal_id,
            {
                "id": principal_id,
                "name": principal_id,
                "type": assignment.get("principal_type", "User"),
            },
        )
        assignments.append(
            {
                "principal_id": principal_id,
                "role_definition_id": assignment["role_definition_id"],
                "scope": assignment["scope"],
            }
        )

    return {
        "subscription_id": subscription_id,
        "role_definitions": role_definitions,
        "principals": list(principals.values()),
        "role_assignments": assignments,
    }
