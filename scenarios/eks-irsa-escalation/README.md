# eks-irsa-escalation

A cross-cloud scenario: an EKS cluster (`k8s.json`) and the AWS account it runs
in (`aws.json`). Neither half has an escalation path on its own; together they
have five.

```bash
trustmesh analyze scenarios/eks-irsa-escalation/aws.json \
  --federate scenarios/eks-irsa-escalation/k8s.json --explain
```

- `dev@example.com` may create pods in `apps`. A pod there can run as the
  `apps/deployer` service account, whose token IRSA exchanges for
  `eks-app-deployer` (its trust's `sub` matches), which may assume
  `platform-admin`.
- `build-bot` may assume `ci-runner`, which the `aws-auth` ConfigMap maps into
  `system:masters`: an AWS identity that is cluster admin.
- `monitoring/metrics` reaches `metrics-reader` through IRSA, but that role holds
  nothing, and `apps/default` is refused by both trusts' `sub` conditions.

`expected-paths.json` and `expected-findings.json` are the pinned goldens
(`python scripts/regen_goldens.py`).
