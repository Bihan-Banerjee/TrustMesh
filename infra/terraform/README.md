# Synthetic vulnerable org (Terraform)

This module describes a deliberately vulnerable AWS IAM environment used as
TrustMesh test data. It mirrors the `starter-org` scenario built in Python
(`packages/trustmesh/trustmesh/ingest/scenarios.py`).

## Do not apply this into a real account

The IAM here is intentionally insecure. The default TrustMesh workflow is
synthetic-first and never applies this module. It is kept valid so that:

- `terraform validate` runs in CI as a guard against drift in the HCL, and
- anyone who wants a live credibility check can apply it into a throwaway
  sandbox account they own and ingest it with the opt-in live reader.

## Offline use (default)

```
terraform init -backend=false
terraform validate
terraform fmt -check -recursive
```

## Opt-in live use (sandbox account only)

```
terraform init
terraform apply
# then ingest with: trustmesh ingest aws --profile <sandbox>
```

IAM resources incur no cost; the S3 bucket is empty. Destroy with
`terraform destroy` when finished.
