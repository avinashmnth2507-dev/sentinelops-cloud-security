# ADR 0003 — Lambda-compatible event processing and scoped approvals

## Status

Accepted.

## Context

Offline replay and its SQLite ledger already share detectors with scan.
Legacy IAM attachment approvals match an AWS-managed policy ARN and principal
across accounts. A single-delivery entry point needs a stricter trust boundary
and a result that preserves event evaluation and pending snapshot work.

## Decision

Require [account-scoped approval schema version 1](../approval-schema.md) at
the Lambda-compatible boundary. Evaluate IAM attachment approval against the
validated CloudTrail recipient account and the exact attachment tuple. Check
that EventBridge account and Region agree with CloudTrail, and supply
approvals through a trusted file selected by the deployment environment.
Keep the legacy format available to offline CLI callers.

Use `sentinelops.lambda_handler.lambda_handler` for one EventBridge envelope.
Its processing function takes trusted approvals explicitly and creates the
shared replay router after validation. Return event and delivery identity,
routing status, operation outcome, findings, and unresolved snapshot hints.
Raise distinct exceptions for invalid input, configuration problems, and
internal failures. Use bounded fields in application logs and keep finding
evidence in the structured result.

Use no persistence at this entry point. For offline replay, preserve
legacy fingerprints and include schema version, recipient-account semantics,
and every recipient account in the scoped fingerprint. A ledger context
mismatch requires a separate path. [SQLite ledger decision](0002-local-event-ledger.md)

## Consequences

The local handler and fixture harness exercise the function signature and
output contract without deployment. Schema agreement checks syntax and
consistency. Future infrastructure must establish producer provenance,
restrict invocation and config writers, and supply retry, quarantine,
durable processing, and result delivery semantics. Optional local discovery
can evaluate pending snapshot hints against a synthetic inventory. Findings
can recur when the same event is invoked again.
[ADR 0004](0004-mocked-resource-state-discovery.md) · [Invocation and retry behavior](https://docs.aws.amazon.com/lambda/latest/dg/invocation-retries.html)
