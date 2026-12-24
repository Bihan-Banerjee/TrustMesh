# IAM evaluation logic: what TrustMesh supports

A core principle of TrustMesh is that it never silently ignores policy language
it does not understand. Anything unsupported is surfaced (an edge marked
conditional, or a documented gap), never dropped. This page tracks the exact
coverage so findings can be trusted and their limits stated plainly.

This is a living document; the tables below record what actually ships.

## Evaluation order

TrustMesh follows AWS's documented order:

1. Explicit `Deny` in any applicable policy wins over everything else.
2. Otherwise, access requires an `Allow` in an identity-based policy, or in a
   resource-based policy naming the principal. Same-account requests need either;
   cross-account requests need both an identity-based and a resource-based allow.
3. Permission boundaries and service control policies (SCPs) can only remove
   access, never add it. SCPs are evaluated per level of the organization: the
   root, each OU on the way down, and the account itself. At every level at
   least one SCP must allow the action, and a `Deny` in any SCP wins. SCPs do not
   apply to principals in the management account.
   Resource control policies (RCPs) work the same way on the resource side: for a
   request to a resource in a member account, in a service RCPs cover (S3, STS,
   SQS, Secrets Manager, KMS), every level must allow it. An environment file
   that only has the older flat `scp_ids` on an account is read as one level.
4. `Condition` blocks gate a statement; an unprovable condition downgrades an
   edge to conditional rather than granting or dropping it. This holds for a
   `Deny` too: a Deny whose conditions might hold makes the matching Allow
   conditional, with the Deny's conditions listed, instead of being skipped.

## Request context

Each principal is evaluated with its own context, so principal-keyed conditions
resolve instead of being left unproven:

| Context key | Source |
| --- | --- |
| `aws:PrincipalAccount` | the principal's account |
| `aws:PrincipalArn` | the principal's id |
| `aws:PrincipalOrgID` | the account's org id, when the environment records one |
| `aws:PrincipalIsAWSService` | `false` for modeled principals |

A cross-account trust gated on `aws:PrincipalOrgID` therefore evaluates to a proven
edge for an in-org principal and is blocked for an out-of-org one.

## Cross-account and public exposure

Trust and resource policies that name another account's root, a specific role or
user in another account, or the public (`*`) create external principal nodes with
the corresponding `can-assume` / `can-access` edge, so cross-account and public
attack surface appears as a real finding rather than being invisible. A bare
12-digit account ID is read as that account's root.

Trust policies are evaluated like any other policy:

- A `Deny` that names the caller (or `*`, or the caller's account root) removes
  the assume edge; a conditional Deny leaves it conditional.
- `NotPrincipal` is supported in trust and resource policies, on Allow and Deny.
- Groups are never assumers. IAM rejects a group as a principal, and `*` or an
  account root lets the group's members assume the role, not the group.

S3 object ARNs (`arn:aws:s3:::bucket/key`) are evaluated against the bucket's
policy and the bucket owner's account.

A `can-run-as` edge (PassRole plus a
compute-creation action) is only drawn when the passed role's trust policy actually
trusts the relevant compute service principal.

## Action and resource matching

| Feature | Status |
| --- | --- |
| `Action` scalar or list | supported |
| `NotAction` | supported (complement over the action catalog) |
| Wildcards `*` and `?` in actions | supported (Rust core + Python fallback) |
| Service action catalog expansion (`s3:*`, `s3:Get*`) | supported (full AWS catalog, 24k actions) |
| Condition keys no service defines | stay unproven, flagged "unknown condition key" |
| `Resource` and `NotResource` ARN matching | supported (case-sensitive glob) |
| ARN policy variables (`${aws:username}`) | not yet, treated as a literal |

## Condition operators

| Operator family | Status |
| --- | --- |
| `StringEquals` / `StringLike` / `StringNotEquals` / `StringEqualsIgnoreCase` | supported |
| `ArnLike` / `ArnEquals` / `ArnNotLike` / `ArnNotEquals` | supported |
| `Bool` / `BinaryEquals` | supported |
| `Numeric*` (Equals, LessThan, GreaterThan, and equals/negation variants) | supported |
| `IpAddress` / `NotIpAddress` (CIDR) | supported |
| `Date*` (Equals, LessThan, GreaterThan, and their variants) | supported |
| `Null` | supported |
| `...IfExists` suffix | supported |
| Set qualifiers (`ForAllValues:`, `ForAnyValue:`) | supported; with a negated operator each request value is negated first, as in AWS |
| Any other operator | reported as unsupported (edge marked conditional, never dropped) |

When a condition key's value is not present in the analysis request context, the
condition is reported as unproven and the edge is marked conditional rather than
being asserted or dropped.

## Exploit preconditions

Unproven conditions that gate a path are classified by how reachable they make it
(`risk/preconditions.py`). A condition an attacker can satisfy from their own
position (a spoofable client attribute, a request tag, plain HTTPS) barely dents
confidence; a real barrier (MFA, a shared `sts:ExternalId`, a source-IP allow list,
an unresolved org boundary) cuts it hard. Each finding carries its preconditions so
a reviewer sees what stands between the attacker and the path.

## Principal types

| Principal | Status |
| --- | --- |
| `AWS` account root and ARNs | supported |
| `Service` (for example `lambda.amazonaws.com`) | supported (gates run-as) |
| `Federated` | supported in ingestion |
| Wildcard `"*"` principal | supported, flagged as public/external exposure |
| External account root (another account's `:root`) | supported, external node + edge |

## Azure RBAC

Azure is evaluated with its own semantics (`trustmesh.azure`), because its model
differs from AWS in two ways that matter: `NotActions` subtract from `Actions`
(this is what separates Contributor from Owner), and scope is hierarchical (an
assignment at a subscription applies to every resource group and resource beneath
it). The two primary escalation vectors are detected: writing role assignments to
self-grant Owner, and assigning a privileged managed identity to compute to run as
it. Findings flow through the same reachability, scoring, and narrative as AWS.

## GCP Cloud IAM

GCP is evaluated with its own semantics (`trustmesh.gcp`). Permissions come from
roles, so a binding's role is expanded to its permission set: predefined roles over
a curated catalog of the escalation-relevant permissions (the same honest-subset
approach as the AWS escalation annotations), custom roles from their `includedPermissions`,
and `roles/owner` as grant-all. Bindings inherit down the resource hierarchy, so a
project-level grant covers every service account in the project, while a binding
scoped to a single service account applies only to it. The documented escalation
vectors are detected:

| Vector | Permission(s) | Edge |
| --- | --- | --- |
| Impersonate a service account | `iam.serviceAccounts.getAccessToken` / `signBlob` / `signJwt` / `implicitDelegation`, or `iam.serviceAccounts.setIamPolicy` | can-assume |
| ActAs on new compute | `iam.serviceAccounts.actAs` plus a deploy permission (`compute.instances.create`, `cloudfunctions.functions.create`, `run.services.create`, ...) | can-run-as |
| Create a service-account key | `iam.serviceAccountKeys.create` | can-create-credential |
| Set IAM policy to self-grant Owner | `resourcemanager.projects.setIamPolicy` | can-attach-policy-to (self) |
| Update a held custom role | `iam.roles.update` while holding a custom role | can-attach-policy-to (self) |

A service account is both a principal and a resource, so reaching an Owner-equivalent
service account through any of these edges is an escalation, and the chains compose
(impersonate a service account that can itself set the IAM policy, and so on).
Findings flow through the same reachability, scoring, and narrative as AWS, and both
Azure and GCP findings carry technique ids.

## The action catalog

`trustmesh/data/actions.json` is generated from AWS's Service Authorization
Reference (`scripts/build_catalog.py`, or `trustmesh catalog update -o file` with
`TRUSTMESH_CATALOG=file`). It lists every action with its access level, resource
types, and condition keys, and a weekly workflow opens a pull request when AWS
publishes changes.

Which actions matter for escalation is curated separately in
`trustmesh/data/escalation_annotations.json`, and a test checks that each of them,
and every action the engine names, exists in the catalog. A catalog refresh
therefore widens `NotAction` and wildcard expansion and the set of known condition
keys, but never changes technique matching by itself.

Condition keys are never asserted from the catalog. An unproven condition on a key
that no service defines stays unproven; its explanation says
"unknown condition key", because that is usually a typo that makes the statement
never apply in AWS.
