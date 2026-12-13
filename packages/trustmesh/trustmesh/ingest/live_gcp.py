"""Read-only live ingestion from GCP Cloud IAM via the Google client libraries.

As with Azure, the SDK calls live behind a :class:`GcpReader` seam so the transform
is tested with a fake reader, while :class:`SdkGcpReader` uses the Google Cloud
libraries (the ``gcp`` extra) read-only. The output is the export dict
``trustmesh.gcp`` already accepts. It reads the project IAM policy, each service
account's own IAM policy (for impersonation grants), the service-account list, and
custom role definitions.
"""

from __future__ import annotations

from typing import Any, Protocol


class GcpReader(Protocol):
    """The read-only GCP IAM data the ingestor needs."""

    def project_bindings(self) -> list[dict[str, Any]]: ...

    def service_accounts(self) -> list[str]: ...

    def service_account_bindings(self, email: str) -> list[dict[str, Any]]: ...

    def custom_roles(self) -> list[dict[str, Any]]: ...


class SdkGcpReader:
    """A :class:`GcpReader` backed by the Google Cloud client libraries (read-only)."""

    def __init__(self, project_id: str) -> None:
        try:
            from google.cloud import resourcemanager_v3
        except ImportError as exc:  # pragma: no cover - needs the gcp extra
            raise ImportError(
                "live GCP ingestion needs the 'gcp' extra: pip install 'trustmesh[gcp]'"
            ) from exc
        self._project_id = project_id
        self._projects = resourcemanager_v3.ProjectsClient()

    def _iam_policy_bindings(self, resource: str) -> list[dict[str, Any]]:
        from google.iam.v1 import iam_policy_pb2

        policy = self._projects.get_iam_policy(
            request=iam_policy_pb2.GetIamPolicyRequest(resource=resource)
        )
        return [{"role": b.role, "members": list(b.members)} for b in policy.bindings]

    def project_bindings(self) -> list[dict[str, Any]]:
        return self._iam_policy_bindings(f"projects/{self._project_id}")

    def service_accounts(self) -> list[str]:
        from google.cloud import iam_admin_v1

        client = iam_admin_v1.IAMClient()
        accounts = client.list_service_accounts(name=f"projects/{self._project_id}")
        return [account.email for account in accounts.accounts]

    def service_account_bindings(self, email: str) -> list[dict[str, Any]]:
        resource = f"projects/{self._project_id}/serviceAccounts/{email}"
        try:
            return self._iam_policy_bindings(resource)
        except Exception:  # a service account with no policy is normal
            return []

    def custom_roles(self) -> list[dict[str, Any]]:
        from google.cloud import iam_admin_v1

        client = iam_admin_v1.IAMClient()
        out: list[dict[str, Any]] = []
        for role in client.list_roles(parent=f"projects/{self._project_id}"):
            out.append({"id": role.name, "permissions": list(role.included_permissions)})
        return out


def ingest_gcp_live(
    project_id: str, *, reader: GcpReader | None = None
) -> dict[str, Any]:
    """Build the GCP export dict from a live project (or an injected reader)."""

    reader = reader or SdkGcpReader(project_id)

    bindings: list[dict[str, Any]] = list(reader.project_bindings())
    service_accounts = list(reader.service_accounts())

    for email in service_accounts:
        for binding in reader.service_account_bindings(email):
            bindings.append(
                {
                    "role": binding["role"],
                    "members": binding["members"],
                    "resource": f"serviceAccount:{email}",
                }
            )

    return {
        "project_id": project_id,
        "service_accounts": service_accounts,
        "role_definitions": list(reader.custom_roles()),
        "bindings": bindings,
    }
