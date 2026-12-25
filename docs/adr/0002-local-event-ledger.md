# ADR 0002 — SQLite event ledger for offline replay

## Status

Accepted.

## Context

Offline replay already validates a whole CloudTrail batch, rejects conflicting
records and collapses equivalent deliveries. Repeated CLI invocations need
durable duplicate detection while preserving stateless replay and keeping
snapshot-required work visible. Local development uses Python 3.12 and uv
without a database service.

## Decision

Use Python's `sqlite3` with a dedicated, optional database. SQLite provides
durable transactions, file locking across processes, and a unique key without
an external dependency. The replay engine depends on the typed `EventLedger`
transaction contract. The CLI selects SQLite at the boundary.

Use the CloudTrail recipient account, Region and event ID as the key. Hash the
validated, unwrapped CloudTrail JSON as serialized with sorted object keys,
ASCII escaping and finite numbers. SHA-256 preserves the existing comparison
scope, including fields omitted from the normalized detector projection and
excluding EventBridge delivery metadata. Store the digest, routing status and
event-check flag alongside the key. A single context row binds the database to
a replay semantics version and the SHA-256 digest of the sorted set of exact
approval tuples. Scoped fingerprints bind the recipient account, approval
schema version, and scope semantics. Legacy fingerprints preserve their
existing representation and remain compatible with the same legacy set.
The SQLite header identifies the application and schema version. Update the replay semantics version when event normalization,
canonicalization, routing, approval interpretation, or detector behavior
changes. Assign a new schema version when the storage layout changes. Version 1
has no migration path. Context or schema incompatibility requires a separate
ledger or a future explicit migration.

Open the database after validating the full event batch and trusted approvals.
Acquire the SQLite write reservation with `BEGIN IMMEDIATE` before reading any
rows. Initialize the schema, verify context, check every identity for
conflicts, evaluate unseen events and insert their outcomes within that
transaction. Commit before returning a report. A waiting process checks
duplicates against committed rows when it acquires the lock. The lock wait is
bounded at five seconds. A duplicate suppresses past findings while preserving
the original routing status and event-check flag.

## Consequences

One writer at a time is appropriate for bounded local batches. The ledger
grows with unique events and has no retention policy or automatic pruning.
Use a local filesystem with SQLite file-locking support and restrict access to
the ledger and reports. The account, Region and event ID still identify event
scope. Legacy approvals can match the same principal type, name and policy
ARN across accounts. Use a fresh database when switching to account-scoped
approvals, including empty sets. Earlier events will be evaluated again in
the new context. [Approval and intake decision](0003-lambda-compatible-event-processing.md)

A recorded `snapshot_required` status tracks a completed event replay with
pending resource inspection. The current ledger neither discovers resources
nor advances snapshot or remediation state. Retain local input if later
processing needs target hints. Optional discovery at the single-event handler
does not read or update the ledger. A successful handler evaluation cannot
complete a replay entry. [ADR 0004](0004-mocked-resource-state-discovery.md)

The committed event ledger and the CLI's report delivery are separate
operations. If the process fails between them, the ledger suppresses the
original findings on retry. It stores no finding bodies to redeliver. A later
delivery stage needs durable report or outbox state and its own retry
contract. This design gives no exactly-once delivery or external notification
guarantee.
