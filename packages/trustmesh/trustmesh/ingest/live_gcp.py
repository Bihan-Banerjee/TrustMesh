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
            from google.cloud import iam_admin_v1, resourcemanager_v3
        except ImportError as exc:
            raise ImportError(
                "live GCP ingestion needs the 'gcp' extra: pip install 'trustmesh[gcp]'"
            ) from exc
        self._project_id = project_id
        self._admin = iam_admin_v1
        self._projects = resourcemanager_v3.ProjectsClient()
        self._iam = iam_admin_v1.IAMClient()

    @staticmethod
    def _request(resource: str) -> Any:
        from google.iam.v1 import iam_policy_pb2

        return iam_policy_pb2.GetIamPolicyRequest(resource=resource)

    @staticmethod
    def _bindings(policy: Any) -> list[dict[str, Any]]:
        return [{"role": b.role, "members": list(b.members)} for b in policy.bindings]

    def project_bindings(self) -> list[dict[str, Any]]:
        resource = f"projects/{self._project_id}"
        return self._bindings(
            self._projects.get_iam_policy(request=self._request(resource))
        )

    def service_accounts(self) -> list[str]:
        # Iterating the pager follows every page; its .accounts is the first only.
        pager = self._iam.list_service_accounts(name=f"projects/{self._project_id}")
        return [account.email for account in pager]

    def service_account_bindings(self, email: str) -> list[dict[str, Any]]:
        # Who may impersonate a service account is its own IAM policy, which the
        # IAM API serves (Resource Manager only serves project policies).
        from google.api_core import exceptions

        resource = f"projects/{self._project_id}/serviceAccounts/{email}"
        try:
            policy = self._iam.get_iam_policy(request=self._request(resource))
        except exceptions.NotFound:  # deleted between the listing and this read
            return []
        return self._bindings(policy)

    def custom_roles(self) -> list[dict[str, Any]]:
        # Only the FULL view carries included_permissions; BASIC leaves them out.
        request = self._admin.ListRolesRequest(
            parent=f"projects/{self._project_id}", view=self._admin.RoleView.FULL
        )
        return [
            {"id": role.name, "permissions": list(role.included_permissions)}
            for role in self._iam.list_roles(request=request)
        ]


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
