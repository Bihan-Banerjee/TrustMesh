"""Real GCP IAM semantics: role expansion, scope inheritance, and the documented
privilege-escalation vectors."""

from __future__ import annotations

from trustmesh.gcp import parse_gcp_export, score_gcp
from trustmesh.gcp.iam import PROJECT, SET_IAM_PROJECT, resource_covers, sa_scope

PROJECT_ID = "proj1"
ADMIN_SA = "admin-sa@proj1.iam.gserviceaccount.com"
ADMIN_SA_MEMBER = f"serviceAccount:{ADMIN_SA}"

EXPORT = {
    "project_id": PROJECT_ID,
    "service_accounts": [ADMIN_SA],
    "role_definitions": [
        {
            "id": "projects/proj1/roles/selfEscalate",
            "permissions": [SET_IAM_PROJECT],
        }
    ],
    "bindings": [
        {"role": "roles/owner", "members": ["user:root@x.com", ADMIN_SA_MEMBER]},
        {
            "role": "roles/iam.serviceAccountTokenCreator",
            "members": ["user:impersonator@x.com"],
            "resource": ADMIN_SA_MEMBER,
        },
        {"role": "roles/iam.serviceAccountUser", "members": ["user:deployer@x.com"]},
        {"role": "roles/compute.instanceAdmin.v1", "members": ["user:deployer@x.com"]},
        {
            "role": "roles/iam.serviceAccountKeyAdmin",
            "members": ["user:keymaker@x.com"],
            "resource": ADMIN_SA_MEMBER,
        },
        {
            "role": "projects/proj1/roles/selfEscalate",
            "members": ["user:selfescalator@x.com"],
        },
        {"role": "roles/viewer", "members": ["user:viewer@x.com"]},
    ],
}


def test_resource_covers() -> None:
    assert resource_covers(PROJECT, sa_scope(ADMIN_SA))
    assert resource_covers(sa_scope(ADMIN_SA), sa_scope(ADMIN_SA))
    assert not resource_covers(sa_scope(ADMIN_SA), PROJECT)


def test_role_expansion_and_owner() -> None:
    model = parse_gcp_export(EXPORT)
    assert model.is_owner(ADMIN_SA_MEMBER)
    assert model.is_owner("user:root@x.com")
    assert not model.is_owner("user:viewer@x.com")
    # Token-creator grants impersonation on the admin SA only.
    assert model.can_do(
        "user:impersonator@x.com",
        "iam.serviceAccounts.getAccessToken",
        sa_scope(ADMIN_SA),
    )
    assert not model.can_do("user:impersonator@x.com", SET_IAM_PROJECT, PROJECT)


def test_findings_cover_every_vector() -> None:
    _, scored = score_gcp(EXPORT)
    by_source = {s.path.source_id: s for s in scored}

    assert "user:impersonator@x.com" in by_source  # impersonate SA
    assert "user:deployer@x.com" in by_source  # actAs + compute
    assert "user:keymaker@x.com" in by_source  # create SA key
    assert "user:selfescalator@x.com" in by_source  # setIamPolicy to self
    # Owners and read-only members are not escalation sources.
    assert "user:root@x.com" not in by_source
    assert "user:viewer@x.com" not in by_source
    assert ADMIN_SA_MEMBER not in by_source


def test_findings_carry_technique_ids() -> None:
    _, scored = score_gcp(EXPORT)
    techniques = {t for s in scored for t in s.path.technique_ids}
    assert "gcp-impersonate-service-account" in techniques
    assert "gcp-actas-compute" in techniques
    assert "gcp-service-account-key-create" in techniques
    assert "gcp-set-iam-policy" in techniques


def test_impersonation_chain_reaches_admin() -> None:
    # A can impersonate SA B; B holds a custom role with setIamPolicy, so B can
    # self-escalate to Owner. A therefore reaches admin through B.
    sa_b = "serviceAccount:escalator-sa@proj1.iam.gserviceaccount.com"
    export = {
        "project_id": PROJECT_ID,
        "service_accounts": ["escalator-sa@proj1.iam.gserviceaccount.com"],
        "role_definitions": [
            {"id": "projects/proj1/roles/setIam", "permissions": [SET_IAM_PROJECT]}
        ],
        "bindings": [
            {"role": "projects/proj1/roles/setIam", "members": [sa_b]},
            {
                "role": "roles/iam.serviceAccountTokenCreator",
                "members": ["user:a@x.com"],
                "resource": sa_b,
            },
        ],
    }
    _, scored = score_gcp(export)
    a_finding = next((s for s in scored if s.path.source_id == "user:a@x.com"), None)
    assert a_finding is not None
    # The path traverses the impersonated SA.
    assert any(sa_b in (e.src, e.dst) for e in a_finding.path.edges)
    assert a_finding.path.length >= 2


def test_gcp_binding_with_unknown_role_is_safe() -> None:
    export = {
        "project_id": "p",
        "bindings": [{"role": "roles/does.not.exist", "members": ["user:x@y.com"]}],
    }
    _, scored = score_gcp(export)
    assert scored == []


def test_public_member_is_external() -> None:
    export = {
        "project_id": PROJECT_ID,
        "service_accounts": [ADMIN_SA],
        "bindings": [
            {"role": "roles/owner", "members": [ADMIN_SA_MEMBER]},
            {
                "role": "roles/iam.serviceAccountTokenCreator",
                "members": ["allUsers"],
                "resource": ADMIN_SA_MEMBER,
            },
        ],
    }
    _, scored = score_gcp(export)
    public = next((s for s in scored if s.path.source_id == "allUsers"), None)
    assert public is not None
    # Public exposure should score maximum external exposure.
    assert public.components.exposure == 1.0
