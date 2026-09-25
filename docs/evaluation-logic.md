# IAM evaluation logic: what TrustMesh supports

A core principle of TrustMesh is that it never silently ignores policy language
it does not understand. Anything unsupported is surfaced (an edge marked
conditional, or a documented gap), never dropped. This page tracks the exact
coverage so findings can be trusted and their limits stated plainly.

This is a living document. Phase 1 implemented the evaluator; the tables below
now record what actually ships.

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
| `Action` scalar or list | supported |
| `NotAction` | supported (complement over the action catalog) |
| Wildcards `*` and `?` in actions | supported (Rust core + Python fallback) |
| Service action catalog expansion (`s3:*`, `s3:Get*`) | supported (curated catalog) |
| `Resource` and `NotResource` ARN matching | supported (case-sensitive glob) |
| ARN policy variables (`${aws:username}`) | not yet, treated as a literal |

## Condition operators

| Operator family | Status |
| --- | --- |
| `StringEquals` / `StringLike` / `StringNotEquals` / `StringEqualsIgnoreCase` | supported |
| `ArnLike` / `ArnEquals` / `ArnNotLike` / `ArnNotEquals` | supported |
| `Bool` | supported |
| `Numeric*` (Equals, LessThan, GreaterThan, and equals/negation variants) | supported |
| `IpAddress` / `NotIpAddress` (CIDR) | supported |
| `Date*` (Equals, LessThan, GreaterThan, and their variants) | supported |
| `Null` | supported |
| `...IfExists` suffix | supported |
| Set qualifiers (`ForAllValues:`, `ForAnyValue:`) | supported |
| Any other operator | reported as unsupported (edge marked conditional, never dropped) |

When a condition key's value is not present in the analysis request context (the
common case, since analysis has no live request), the condition is reported as
unproven and the edge is marked conditional rather than being asserted or
dropped.

## Principal types

| Principal | Status |
| --- | --- |
| `AWS` account root and ARNs | supported in ingestion |
| `Service` (for example `lambda.amazonaws.com`) | supported in ingestion |
| `Federated` | supported in ingestion, evaluation planned Phase 1 |
| Wildcard `"*"` principal | supported, flagged as external exposure |
