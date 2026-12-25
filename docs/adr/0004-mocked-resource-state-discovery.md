# ADR 0004 — Mocked resource-state discovery

## Status

Accepted.

## Context

Successful EC2 and S3 configuration changes already route to pending
snapshot work. CloudTrail fields identify the operation and may name its
target. Resource policy evaluation needs observed configuration supplied
through a trusted source.

## Decision

Keep resource discovery optional at the single-event processing boundary.
Pass a typed read-only provider to the evaluator. The Lambda-compatible
handler can select the local implementation through
`SENTINELOPS_SNAPSHOTS_FILE`. Use a versioned, strictly validated inventory
and look up the exact recipient account, Region, resource type and ID.
Retrieve one snapshot and reuse the existing network or S3 detector.
Separate state and activity provenance in the response and log bounded
outcomes and counts. Preserve the existing response and logs when discovery
is disabled. [Inventory and provider contract](../snapshot-schema.md)

Use a 24-hour maximum snapshot age to support local tests with a fixed
evaluation time. Require the snapshot to be captured between the event
time and evaluation time, inclusive. Keep pending work visible when
identity, freshness, or the provider prevents evaluation.

## Consequences

The fixture provider models a single synthetic partition and one owner and
home Region per S3 bucket name. A fresh snapshot can show only the
simulated state at capture time. AWS ownership discovery, live API access,
historical state reconstruction, and retry behavior require separate
design. Both replay modes retain their existing semantics. A response from
the local handler changes no SQLite records. Durable resolution of pending
work and distributed state remain future tasks.
