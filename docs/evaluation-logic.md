# IAM evaluation logic: what TrustMesh supports

A core principle of TrustMesh is that it never silently ignores policy language
it does not understand. Anything unsupported is surfaced (an edge marked
conditional, or a documented gap), never dropped. This page tracks the exact
coverage so findings can be trusted and their limits stated plainly.

This is a living document. Phase 0 records the intended contract; Phase 1 fills
in each row as the evaluator implements it.

## Evaluation order

TrustMesh follows AWS's documented order:

1. Explicit `Deny` in any applicable policy wins over everything else.
2. Otherwise, access requires an `Allow` in an identity-based policy, or in a
   resource-based policy naming the principal, combined per AWS rules.
3. Permission boundaries and service control policies (SCPs) can only remove
   access, never add it.
4. `Condition` blocks gate a statement; an unprovable condition downgrades an
   edge to conditional rather than granting or dropping it.

## Action and resource matching

| Feature | Status |
| --- | --- |
| `Action` scalar or list | planned Phase 1 |
| `NotAction` | planned Phase 1 |
| Wildcards `*` and `?` in actions | supported (Rust core + Python fallback) |
| Service action catalog expansion (`s3:*`, `s3:Get*`) | planned Phase 1 |
| `Resource` and `NotResource` ARN matching | planned Phase 1 |
| ARN wildcards and variables (`${aws:username}`) | partial, documented per row |

## Condition operators

| Operator family | Status |
| --- | --- |
| `StringEquals` / `StringLike` / `StringNotEquals` | planned Phase 1 |
| `ArnLike` / `ArnEquals` | planned Phase 1 |
| `Bool` | planned Phase 1 |
| `IpAddress` / `NotIpAddress` | planned Phase 1 |
| `DateGreaterThan` / `DateLessThan` | planned Phase 1 |
| `Null` | planned Phase 1 |
| Set operators (`ForAllValues`, `ForAnyValue`) | not yet, reported as unproven |
| Everything else | reported as unproven (edge marked conditional) |

## Principal types

| Principal | Status |
| --- | --- |
| `AWS` account root and ARNs | supported in ingestion |
| `Service` (for example `lambda.amazonaws.com`) | supported in ingestion |
| `Federated` | supported in ingestion, evaluation planned Phase 1 |
| Wildcard `"*"` principal | supported, flagged as external exposure |
