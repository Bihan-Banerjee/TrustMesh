"""The library of published AWS privilege-escalation techniques.

Each technique is a small declarative rule that recognizes a graph edge (or the
compound edge the builder derives for PassRole plus compute) as an instance of a
known, documented escalation method. The reference set is the widely cited Rhino
Security Labs catalog of AWS IAM privilege-escalation methods.

Keeping techniques declarative means the catalog is auditable and extensible:
adding a method is adding a row, and every match is explainable by pointing at
the exact edge and the statement that granted it.
"""

from __future__ import annotations

from dataclasses import dataclass

from trustmesh.ir.edges import EdgeVerb, PermissionEdge

RHINO = "Rhino Security Labs: AWS IAM privilege escalation methods"
AZURE_REF = (
    "Azure RBAC privilege-escalation vectors (role-assignment and managed identity)"
)
GCP_REF = "Rhino Security Labs: GCP IAM privilege escalation methods"
K8S_REF = "Kubernetes RBAC good practices: privilege escalation risks"
FEDERATION_REF = "Workload identity federation (EKS IRSA and Pod Identity, GKE, AKS)"


@dataclass(frozen=True)
class Technique:
    """One published escalation technique and how to recognize it on an edge."""

    technique_id: str
    name: str
    verb: EdgeVerb
    impact: str
    reference: str = RHINO
    action_equals: str | None = None
    action_contains: str | None = None

    def matches(self, edge: PermissionEdge) -> bool:
        if edge.verb is not self.verb:
            return False
        if self.action_equals is not None and edge.action != self.action_equals:
            return False
        return not (
            self.action_contains is not None and self.action_contains not in edge.action
        )


TECHNIQUES: tuple[Technique, ...] = (
    Technique(
        "iam-attach-user-policy",
        "Attach a managed policy to a user",
        EdgeVerb.CAN_ATTACH_POLICY_TO,
        "attach AdministratorAccess to a user you control",
        action_equals="iam:AttachUserPolicy",
    ),
    Technique(
        "iam-put-user-policy",
        "Inline-policy a user",
        EdgeVerb.CAN_ATTACH_POLICY_TO,
        "write an admin inline policy onto a user you control",
        action_equals="iam:PutUserPolicy",
    ),
    Technique(
        "iam-attach-role-policy",
        "Attach a managed policy to a role",
        EdgeVerb.CAN_ATTACH_POLICY_TO,
        "attach AdministratorAccess to a role you control",
        action_equals="iam:AttachRolePolicy",
    ),
    Technique(
        "iam-put-role-policy",
        "Inline-policy a role",
        EdgeVerb.CAN_ATTACH_POLICY_TO,
        "write an admin inline policy onto a role you control",
        action_equals="iam:PutRolePolicy",
    ),
    Technique(
        "iam-attach-group-policy",
        "Attach a managed policy to a group",
        EdgeVerb.CAN_ATTACH_POLICY_TO,
        "attach AdministratorAccess to a group you belong to",
        action_equals="iam:AttachGroupPolicy",
    ),
    Technique(
        "iam-put-group-policy",
        "Inline-policy a group",
        EdgeVerb.CAN_ATTACH_POLICY_TO,
        "write an admin inline policy onto a group you belong to",
        action_equals="iam:PutGroupPolicy",
    ),
    Technique(
        "iam-create-access-key",
        "Create access keys for another user",
        EdgeVerb.CAN_CREATE_CREDENTIAL,
        "mint long-lived credentials for a more privileged user",
        action_equals="iam:CreateAccessKey",
    ),
    Technique(
        "iam-create-login-profile",
        "Create a console login profile for a user",
        EdgeVerb.CAN_CREATE_CREDENTIAL,
        "set a console password on a more privileged user",
        action_equals="iam:CreateLoginProfile",
    ),
    Technique(
        "iam-update-login-profile",
        "Reset a user's console password",
        EdgeVerb.CAN_CREATE_CREDENTIAL,
        "reset the console password of a more privileged user",
        action_equals="iam:UpdateLoginProfile",
    ),
    Technique(
        "iam-update-assume-role-policy",
        "Rewrite a role's trust policy",
        EdgeVerb.CAN_MODIFY_POLICY_OF,
        "rewrite a role's trust policy to allow yourself, then assume it",
        action_equals="iam:UpdateAssumeRolePolicy",
    ),
    Technique(
        "sts-assume-role",
        "Assume a more privileged role",
        EdgeVerb.CAN_ASSUME,
        "assume a role whose trust policy allows you",
        action_equals="sts:AssumeRole",
    ),
    Technique(
        "passrole-lambda",
        "PassRole to a new Lambda function",
        EdgeVerb.CAN_RUN_AS,
        "create a Lambda function that runs as a passed privileged role",
        action_contains="lambda:CreateFunction",
    ),
    Technique(
        "passrole-ec2",
        "PassRole to a new EC2 instance",
        EdgeVerb.CAN_RUN_AS,
        "launch an EC2 instance with a passed privileged instance profile",
        action_contains="ec2:RunInstances",
    ),
    Technique(
        "passrole-glue",
        "PassRole to a Glue dev endpoint",
        EdgeVerb.CAN_RUN_AS,
        "create a Glue dev endpoint that runs as a passed privileged role",
        action_contains="glue:CreateDevEndpoint",
    ),
    Technique(
        "passrole-cloudformation",
        "PassRole to a CloudFormation stack",
        EdgeVerb.CAN_RUN_AS,
        "create a CloudFormation stack that acts as a passed privileged role",
        action_contains="cloudformation:CreateStack",
    ),
    Technique(
        "passrole-datapipeline",
        "PassRole to a Data Pipeline",
        EdgeVerb.CAN_RUN_AS,
        "create a Data Pipeline that runs as a passed privileged role",
        action_contains="datapipeline:CreatePipeline",
    ),
    # Azure RBAC escalation vectors.
    Technique(
        "azure-role-assignment-write",
        "Write a role assignment to grant Owner",
        EdgeVerb.CAN_ATTACH_POLICY_TO,
        "assign the Owner role to yourself at a scope you can write assignments on",
        reference=AZURE_REF,
        action_equals="Microsoft.Authorization/roleAssignments/write",
    ),
    Technique(
        "azure-managed-identity-runas",
        "Run as a privileged managed identity",
        EdgeVerb.CAN_RUN_AS,
        "assign a privileged user-assigned managed identity to compute you create",
        reference=AZURE_REF,
        action_contains="ManagedIdentity",
    ),
    # GCP IAM escalation vectors.
    Technique(
        "gcp-set-iam-policy",
        "Set IAM policy to grant yourself Owner",
        EdgeVerb.CAN_ATTACH_POLICY_TO,
        "call setIamPolicy on the project to grant yourself the Owner role",
        reference=GCP_REF,
        action_equals="resourcemanager.projects.setIamPolicy",
    ),
    Technique(
        "gcp-update-role",
        "Update a custom role you hold",
        EdgeVerb.CAN_ATTACH_POLICY_TO,
        "add permissions to a custom role that is granted to you",
        reference=GCP_REF,
        action_equals="iam.roles.update",
    ),
    Technique(
        "gcp-impersonate-service-account",
        "Impersonate a privileged service account",
        EdgeVerb.CAN_ASSUME,
        "mint tokens for, or rewrite the IAM policy of, a privileged service account",
        reference=GCP_REF,
        action_contains="serviceAccounts",
    ),
    Technique(
        "gcp-actas-compute",
        "ActAs a service account on new compute",
        EdgeVerb.CAN_RUN_AS,
        "deploy compute that runs as a service account you can actAs",
        reference=GCP_REF,
        action_contains="actAs",
    ),
    Technique(
        "gcp-service-account-key-create",
        "Create a key for a privileged service account",
        EdgeVerb.CAN_CREATE_CREDENTIAL,
        "create a long-lived key for a more privileged service account",
        reference=GCP_REF,
        action_equals="iam.serviceAccountKeys.create",
    ),
    # Kubernetes RBAC escalation vectors. Edge actions carry a ``k8s:`` prefix.
    Technique(
        "k8s-pod-exec",
        "Exec into a pod running as a privileged service account",
        EdgeVerb.CAN_RUN_AS,
        "run commands in a running pod and read its service-account token",
        reference=K8S_REF,
        action_equals="k8s:create pods/exec",
    ),
    Technique(
        "k8s-nodes-proxy",
        "Reach the kubelet API through nodes/proxy",
        EdgeVerb.CAN_RUN_AS,
        "exec into any pod on a node through the kubelet, bypassing pod RBAC",
        reference=K8S_REF,
        action_equals="k8s:get nodes/proxy",
    ),
    Technique(
        "k8s-pod-create",
        "Create a pod that runs as a privileged service account",
        EdgeVerb.CAN_RUN_AS,
        "create a pod or workload that mounts a more privileged service account",
        reference=K8S_REF,
        action_contains="k8s:create ",
    ),
    Technique(
        "k8s-sa-token-create",
        "Mint a token for a privileged service account",
        EdgeVerb.CAN_CREATE_CREDENTIAL,
        "request a token for a more privileged service account (TokenRequest API)",
        reference=K8S_REF,
        action_equals="k8s:create serviceaccounts/token",
    ),
    Technique(
        "k8s-secret-token",
        "Read or mint a service-account token secret",
        EdgeVerb.CAN_CREATE_CREDENTIAL,
        "read a legacy token secret, or create one bound to a privileged service account",
        reference=K8S_REF,
        action_contains="secrets",
    ),
    Technique(
        "k8s-impersonate",
        "Impersonate a privileged user, group or service account",
        EdgeVerb.CAN_ASSUME,
        "send requests as a more privileged identity with impersonation headers",
        reference=K8S_REF,
        action_contains="k8s:impersonate",
    ),
    Technique(
        "k8s-rbac-bind",
        "Bind cluster-admin to yourself",
        EdgeVerb.CAN_ATTACH_POLICY_TO,
        "create a ClusterRoleBinding to an admin ClusterRole you may bind",
        reference=K8S_REF,
        action_contains="k8s:bind",
    ),
    Technique(
        "k8s-rbac-escalate",
        "Escalate a ClusterRole you hold",
        EdgeVerb.CAN_ATTACH_POLICY_TO,
        "add wildcard rules to a ClusterRole bound to you (the escalate verb)",
        reference=K8S_REF,
        action_contains="k8s:escalate",
    ),
    # Cross-cloud workload identity bridges (trustmesh.federate).
    Technique(
        "eks-irsa",
        "Assume an IAM role with a service-account token (IRSA)",
        EdgeVerb.CAN_ASSUME,
        "exchange the pod's projected token for the IAM role its OIDC trust allows",
        reference=FEDERATION_REF,
        action_equals="sts:AssumeRoleWithWebIdentity",
    ),
    Technique(
        "eks-pod-identity",
        "Receive an IAM role through EKS Pod Identity",
        EdgeVerb.CAN_ASSUME,
        "run as the service account a Pod Identity association maps to an IAM role",
        reference=FEDERATION_REF,
        action_equals="eks-auth:AssumeRoleForPodIdentity",
    ),
    Technique(
        "eks-iam-mapping",
        "Authenticate to the cluster as a mapped IAM identity",
        EdgeVerb.CAN_ASSUME,
        "use an IAM identity that aws-auth or an access entry maps into the cluster",
        reference=FEDERATION_REF,
        action_contains="eks:",
    ),
    Technique(
        "gke-workload-identity",
        "Act as a Google service account through Workload Identity",
        EdgeVerb.CAN_ASSUME,
        "use the Kubernetes service account that may act as a Google service account",
        reference=FEDERATION_REF,
        action_equals="iam.workloadIdentityUser",
    ),
    Technique(
        "aks-workload-identity",
        "Act as an Azure identity through a federated credential",
        EdgeVerb.CAN_ASSUME,
        "exchange the pod's token for the Azure identity its federated credential trusts",
        reference=FEDERATION_REF,
        action_equals="azure:federated-credential",
    ),
)


def match_edge(edge: PermissionEdge) -> Technique | None:
    """Return the first technique that recognizes this edge, if any."""

    for technique in TECHNIQUES:
        if technique.matches(edge):
            return technique
    return None


def technique_by_id(technique_id: str) -> Technique | None:
    for technique in TECHNIQUES:
        if technique.technique_id == technique_id:
            return technique
    return None
