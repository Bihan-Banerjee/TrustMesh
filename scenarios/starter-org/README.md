# Scenario: starter-org

The primary synthetic environment. `environment.json` is generated from
`trustmesh.ingest.scenarios.build_starter_org` (run `trustmesh scenarios emit`).
It is the running demo and the ground truth for the reachability engine.

Account `111122223333` (acme-prod). External account `999988887777` (partner).

## Seeded escalation setups (expected findings)

These are the paths the reachability engine finds. The exact expected output is
pinned in `expected-paths.json` in this directory and compared by the golden test
`tests/reach/test_golden.py`. Regenerate it deliberately only when a change to the
engine is intended:

```
trustmesh analyze scenarios/starter-org/environment.json -o scenarios/starter-org/expected-paths.json
```

1. Self-attach to admin.
   `user/alice` has inline `SelfAttach` allowing `iam:AttachUserPolicy` on
   herself, so she can attach `AdministratorAccess` and become admin.

2. PassRole plus Lambda.
   `role/ci-deployer` has `iam:PassRole` on `role/admin` plus
   `lambda:CreateFunction`, so it can create a function running as the admin role
   and reach admin. `alice` can assume `ci-deployer`, so this also chains from
   alice.

3. Cross-account assumption.
   `role/partner-access` trusts external account `999988887777` and holds
   `AdministratorAccess`. It is externally assumable, which raises its exposure
   and risk score.

4. Over-broad resource policy.
   `s3://acme-data-lake` (PII) grants `s3:*` to the whole account, widening the
   blast radius of any identity that reaches the account.

## Notes

The two escalation chains that reach admin (setups 1 and 2, both startable from
`alice`) are the headline paths for the demo. The remediation phase targets the
`SelfAttach` statement and the `PassAdminRole` statement to show measurable
before and after path reduction.
