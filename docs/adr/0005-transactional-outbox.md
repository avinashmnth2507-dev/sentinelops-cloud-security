# ADR 0005 — Durable replay with a transactional outbox

## Status

Accepted.

## Context

Version 1 replay commits event identities before writing the CLI report.
A process interruption between those steps can suppress findings on retry
because the ledger has no finding bodies. SentinelOps needs an offline path
that keeps findings available for delivery across process restarts. The
same event can trigger several policies, and some routed events still
require resource snapshots.

## Decision

Durable replay uses Python's standard-library SQLite adapter with a new
version 2 database. It uses the SentinelOps application ID and retains the
evaluation context and processed event schema described in
[ADR 0002](0002-local-event-ledger.md). The evaluation context binds the
database to replay semantics and a fingerprint of the account-scoped
approval configuration. Event identity combines the CloudTrail recipient
account, Region, and event ID. The fingerprint covers the canonical
CloudTrail record and excludes EventBridge delivery metadata.

Both replay adapters validate the application ID, expected schema version,
and evaluation context. The durable adapter also checks that its four
tables are present. Version 1 and version 2 require separate paths. A
version 1 ledger records event status only. Retained input may be
re-evaluated explicitly in a fresh
version 2 database under its selected approvals and evaluation semantics.

| Table | Contents |
| --- | --- |
| `evaluation_context` | Singleton with the replay semantics version and scoped approval fingerprint. |
| `processed_events` | Event key, canonical fingerprint, processing status, and event-check flag. |
| `findings` | Stable finding ID, foreign key to the event, and serialized finding JSON. |
| `outbox` | Stable delivery ID, unique foreign key to the finding, state, attempt number, next eligible time or lease expiry, and optional terminal failure reason. |

Identifiers use SHA-256 over JSON arrays. A finding ID includes its ID
namespace, event key, policy ID, and resource ID. Detector output must
have a unique policy and resource pair within an event. A delivery ID
uses a separate namespace and the finding ID. The database has one
delivery row per finding for one logical destination.

The replay reader validates the whole batch before opening the database.
Inside a single `BEGIN IMMEDIATE` transaction it checks all stored
fingerprints, runs applicable detectors for new events, and inserts event,
finding, and outbox rows. This transaction also includes initialization on
a new database. The adapter enables foreign keys and full synchronous
mode and bounds lock acquisition at five seconds. Reports are returned
after commit. A pending snapshot stays pending on duplicate replay and
its target can be recovered from the report or retained input. The
Lambda-compatible handler provides independent mocked snapshot discovery.

## Recovery and delivery

Each drain bounds the number of sends and expired final leases it handles.
The worker claims eligible records in order of next eligible time and
delivery ID. A claim commits the incremented attempt number and 30-second
lease before calling the destination. The destination call runs outside
SQLite. Claims, expired-lease recovery, and settlement sample wall-clock
time after SQLite acquires the write reservation. Settlement uses that
sample to authorize a conditional update for the matching in-flight
attempt. A lease expiring at or before the sampled time cannot authorize
settlement. The transaction may finish committing after the lease expires
if settlement was authorized while it was valid.

An explicit acknowledgement marks delivery complete. Retry responses,
missing acknowledgements, and ordinary destination exceptions schedule
a five-second retry from the authorization time until the third attempt.
Rejection and exhausted retry budgets result in a terminal failure. A
later drain records terminal failure for an expired final lease.

If a process exits before the replay transaction commits, SQLite rolls
back the event, findings, and outbox together. If it exits after commit
and before printing the report, a subsequent drain still has the committed
findings. If it exits after claiming a delivery and before committing an
acknowledgement, an eligible later drain can reclaim the expired lease
with the same delivery ID. Expired leases consume attempts even if the
original worker stopped before invoking the destination. A lost or stale
acknowledgement can require a repeated destination call.

Delivery uses at-least-once semantics within the retry budget. Destination
acceptance and the local acknowledgement commit are separate operations,
so duplicate sends are possible. Recipients can deduplicate using the
delivery ID. A terminal failure may represent zero actual sends or a send
whose acceptance was never confirmed. The terminal row and the original
finding remain available for review.

## Limits

The adapter targets a local filesystem with SQLite locking and one writer
at a time. Delivery timing depends on local wall-clock time. Destination adapters
need their own timeouts that allow settlement authorization before lease
expiry. The CLI mock uses stdout to simulate destination responses.
Operators invoke each drain. Findings and terminal failure records are
retained indefinitely for review. Snapshot completion, terminal redrive,
and live delivery would require separate workflows. A local database and
its outputs can contain sensitive finding evidence and require the same
access controls as the original inputs.
