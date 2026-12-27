# SentinelOps CLI

Run these commands from the repository root with the Python 3.12 uv
environment already synced.

```sh
uv run --offline --locked sentinelops --version
uv run --offline --locked sentinelops scan --help
uv run --offline --locked sentinelops scan --resource-type inventory --input examples/inventory/noncompliant.json --approvals examples/events/iam/approvals.json
uv run --offline --locked sentinelops scan --resource-type inventory --input examples/inventory/noncompliant.json --approvals examples/events/iam/approvals.json --format table
```

The same commands with `examples/inventory/compliant.json` yield zero
findings. The `examples/inventory/malformed.json` fixture includes a valid
security group followed by a CloudTrail event with a missing trail target
and fails before evaluation.

## Scan options

| Option | Accepted values |
| --- | --- |
| `--input PATH` | Required UTF-8 JSON file. |
| `--resource-type TYPE` | `security-group` (default), `s3`, `iam-policy`, `iam-event`, `cloudtrail-event`, or `inventory`. |
| `--approvals PATH` | Required for `iam-event` and `inventory`, including empty inputs. These two modes accept this option. |
| `--format FORMAT` | `json` (default) or `table`. |

## Inventory schema version 1

The top-level object requires exactly these keys. This is a valid empty
inventory.

```json
{
  "schema_version": 1,
  "security_groups": [],
  "s3_buckets": [],
  "iam_policies": [],
  "iam_events": [],
  "cloudtrail_events": []
}
```

| Required field | Accepted value |
| --- | --- |
| `schema_version` | JSON integer `1`. |
| `security_groups` | Array of group objects with `GroupId` and `IpPermissions`. [Security group fields](architecture/overview.md#ec2-security-groups) |
| `s3_buckets` | Array of bucket snapshots with `BucketName`, `PolicyStatus`, `PublicAccessBlockConfiguration`, and `Versioning`. [S3 fields](architecture/overview.md#s3-bucket-snapshots) |
| `iam_policies` | Array of snapshots with `PolicyId` and `PolicyDocument`. [IAM policy fields](architecture/overview.md#static-policy-snapshots) |
| `iam_events` | Array of synthetic activity events with `eventID`, `eventSource`, `eventName`, and `userIdentity`. Include relevant root activity across AWS services and IAM attachment events here. [IAM activity fields](architecture/overview.md#activity-events) |
| `cloudtrail_events` | Array of synthetic CloudTrail-style events for logging checks, with `eventID`, `eventSource`, and `eventName`. Successful in-scope calls require a trail target. [CloudTrail fields](architecture/overview.md#cloudtrail-logging-activity) |

Each section must be an array, even when it contains one record. Unknown or
missing top-level fields, duplicate JSON keys, unsupported versions, wrong
section types, and invalid records fail the entire scan. Supply individual
records directly in the arrays.
Record-level parsers follow the standalone validation rules, including their
handling of unrelated metadata. Equivalent normalized snapshots and events
collapse within a section, and conflicting records with the same ID fail.
Repeated security group IDs merge ingress permissions as in standalone mode.

Supply approvals independently of the inventory and its event producers.
Both the account-scoped version 1 and legacy CLI formats are accepted.
Scoped IAM scans require a valid `recipientAccountId` on successful
attachments. An explicit empty allowlist approves nothing. See the
[approval schema](approval-schema.md).

An empty section means the scan received zero records for that section.
The CLI uses supplied synthetic snapshots and completed event records.
Completeness, freshness, and authenticity depend on the supplied data.
The scanner has no live AWS discovery, AWS API access, event ingestion, or
remediation. Zero findings covers only applicable checks on the supplied
input. The two event arrays are evaluated independently and have no cross-section
event correlation. Supply an event in both sections if it should be evaluated
by both detectors and it satisfies both record schemas.

## Output and exit codes

JSON output is an array of finding objects with `policy_id`, `severity`,
`resource_id`, `description`, `evidence`, and `recommended_action`. The
terminal table shows policy ID, severity, resource ID, and description,
followed by total findings and counts for each severity. Long resource IDs
can widen the table. IAM event findings
use the event ID and CloudTrail logging findings use the trail target as
their resource ID. Use JSON for the full evidence and recommendations.

Inventory output follows section order from the schema above and preserves
the detector's order within each section. Identical findings collapse while
findings with different policy IDs or evidence remain visible.

| Code | Meaning |
| --- | --- |
| `0` | Valid scan with zero findings. JSON output is `[]`. Help and version also exit with `0`. |
| `1` | Valid scan with one or more findings. |
| `2` | Usage, input, or approval configuration error. Diagnostics go to stderr and stdout is empty in both formats. |

## Replay

```sh
uv run --offline --locked sentinelops replay --input examples/events/replay/mixed.json --approvals examples/events/iam/approvals.json
uv run --offline --locked sentinelops replay --input examples/events/replay/no-findings.json --approvals examples/events/iam/approvals.json
uv run --offline --locked sentinelops replay --input examples/events/replay/malformed.json --approvals examples/events/iam/approvals.json
```

`--input` and `--approvals` are required. `--state-db PATH` enables
persistent replay with a version 1 ledger. `--durable-db PATH` enables
durable replay with findings and an outbox. Replay accepts one UTF-8 JSON
array, including an empty array. Every member is a raw synthetic CloudTrail
management record or a supported EventBridge envelope. CloudTrail log files
with a `Records` wrapper and LookupEvents responses are outside this format.

### Raw records and envelopes

Each raw record requires `eventID`, `eventSource`, `eventName`, `eventTime`,
`awsRegion`, `recipientAccountId`, and a `userIdentity` object. Event IDs
use ASCII letters, digits, hyphens, and underscores. Sources are dotted
hostnames and names are API-style identifiers. Times use a calendar-valid
RFC 3339 timestamp with an explicit offset or `Z`. The recipient account
must be a 12-digit string. The Region must have AWS Region syntax. Optional
`managementEvent` and `eventCategory` must be `true` and `"Management"`.
Optional `eventType` accepts `AwsApiCall`, `AwsConsoleSignIn`,
`AwsConsoleAction`, or `AwsServiceEvent`.

Caller `type`, `accountId`, `arn`, and `principalId` are retained when
present. Account IDs have 12 digits. A concrete caller ARN's account must
agree with the caller account if both specify one. Explicit root identity
requires its own account ID, and any supplied ARN must identify that
account's root. An ARN alone cannot establish root identity. An explicit
different identity type with a root ARN is invalid. Caller and recipient
account IDs can differ.

The existing [IAM activity rules](architecture/overview.md#activity-events)
and [CloudTrail logging rules](architecture/overview.md#cloudtrail-logging-activity)
govern attachment and trail targets. Either error field indicates failure.
Completed calls without error fields are successful, with an explicit
result required to establish a successful `ConsoleLogin`. A login lacking
both a result and errors has outcome `unknown`. Request and response fields
may be omitted, null, or objects as applicable. Replay retains the
attachment, trail, EC2 group ID or name, S3 bucket name, and optional
CloudTrail `resources` entries with `ARN`, `accountId`, and `type` where
supplied. Snapshot target hints may be absent. The full request, response,
and caller session payload are excluded from the report.

An EventBridge envelope has exactly `version`, `id`, `source`,
`detail-type`, `account`, `time`, `region`, and `detail`, with optional
`resources` as an array of strings. Use version `"0"` and an object-valued
`detail` containing all required raw record fields. The supported envelope
types are listed below.

| `detail-type` | Required `detail.eventType` |
| --- | --- |
| `AWS API Call via CloudTrail` | `AwsApiCall` |
| `AWS Console Sign In via CloudTrail` | `AwsConsoleSignIn` |

The envelope source `aws.<service>` must match `detail.eventSource`
`<service>.amazonaws.com`. Envelope account and Region must match the
record's recipient account and Region. Envelope ID, time, and resources
are separate delivery metadata and may differ from the CloudTrail ID,
time, and resources. Missing CloudTrail fields are never filled from the
envelope or the caller. Conflicting or malformed metadata fails the batch.

### Routing and report

| Activity | Checks |
| --- | --- |
| Explicitly identified root activity across any supported record source | IAM-002, including failed operations and unknown login outcomes. |
| IAM `AttachRolePolicy`, `AttachUserPolicy`, `AttachGroupPolicy` | IAM-003 evaluates the attachment against the trusted allowlist and can report successful attachments. |
| CloudTrail `StopLogging`, `DeleteTrail` | LOG-001 or LOG-002 for successful calls. |
| EC2 `CreateSecurityGroup`, `DeleteSecurityGroup`, `AuthorizeSecurityGroupIngress`, `RevokeSecurityGroupIngress`, `ModifySecurityGroupRules` | Successful calls require a security group snapshot to evaluate state. |
| S3 `CreateBucket`, `DeleteBucket`, `PutBucketPolicy`, `DeleteBucketPolicy`, `PutBucketPublicAccessBlock`, `DeleteBucketPublicAccessBlock`, `PutPublicAccessBlock`, `DeletePublicAccessBlock`, `PutBucketVersioning`, `PutBucketAcl` | Successful calls require a bucket snapshot to evaluate state. |

Findings accumulate across applicable event detectors. A failed state
change with no event check is `ignored`. An event with no applicable event
or snapshot route is `unsupported`. Successful recognized state changes
have status `snapshot_required` even if an event detector also runs. Other
events checked by an event detector have status `evaluated`, including
approved attachments and failed IAM or CloudTrail operations.

The JSON report has `statistics` and `events`. Each result contains a
`record` with the normalized `event` and sorted distinct `envelopes`, a
`status`, an `event_checks_evaluated` boolean, and a `findings` array with
the same finding schema as scan output. Each unique record is sorted by
recipient account, Region, and CloudTrail event ID. Repeated records with
the same key collapse when their CloudTrail JSON content agrees after
ignoring object key order. Any different content under the same key fails
the entire batch. Envelope metadata is excluded from the comparison.
Without `--state-db`, deduplication lasts for the input batch.

| Statistic | Counts |
| --- | --- |
| `input_events` | Entries supplied, including repeats. |
| `duplicates` | Repeated entries collapsed after validation. |
| `evaluated_events` | Unique records on which an event detector ran, even if it produced no finding. |
| `unsupported_events`, `snapshot_required_events`, `ignored_events` | Unique records with the respective status. A snapshot-required record can also contribute to `evaluated_events`. |
| `findings` | Total findings. One event can contribute more than one. |

The required trusted file accepts the account-scoped and legacy CLI
formats. Scoped matches validate the CloudTrail recipient account in
addition to principal type, name, and policy ARN. Legacy approvals can
match across multiple accounts. Any approval claims in event payloads
have no effect. [Approval schema and scope](approval-schema.md)

| Code | Meaning |
| --- | --- |
| `0` | Valid batch with zero findings. The report can still include records that require further evaluation. |
| `1` | Valid batch with one or more findings. |
| `2` | Invalid usage, input, or approval configuration. Diagnostics go to stderr and stdout is empty. |

Zero findings applies only to the event checks performed. Replay uses
local files and has no live EventBridge ingestion, deployed Lambda
function, or resource state discovery.

### Persistent replay

```sh
mkdir -p .sentinelops
uv run --offline --locked sentinelops replay \
  --input examples/events/replay/mixed.json \
  --approvals examples/events/iam/approvals.json \
  --state-db .sentinelops/replay.sqlite3
```

Use a dedicated local path with an existing parent directory. The command
initializes a new path or an empty file and reuses compatible SentinelOps
ledgers. It rejects unrelated databases and unsupported schema versions.
The [README demo](../README.md#persistent-replay-demo) creates a fresh path
and captures two runs.

The ledger stores a SHA-256 fingerprint of the complete validated CloudTrail
JSON object using sorted object keys. Whitespace, object-key order, and
EventBridge delivery metadata do not affect the fingerprint. Array order
and differences in CloudTrail fields, including fields outside detector
inputs, do affect it. A previously recorded key with a different fingerprint
rejects the whole batch. EventBridge IDs never participate in the key.

A ledger is bound to one replay semantics version and one fingerprint of
the validated approval set. Formatting, approval order, and repeated
identical entries leave the context unchanged. A different effective
approval set, scope, schema, or replay semantics version triggers a context
error. Old ledgers remain compatible with unchanged legacy approvals.
Use a separate ledger path when switching to the scoped schema, even for an
empty allowlist. A fresh ledger evaluates prior inputs again.

The persistent report adds `previously_processed` per event. A matching
record from an earlier run uses its stored status and `event_checks_evaluated`
value, with an empty `findings` array. For those records, the boolean
describes the original evaluation. `snapshot_required` remains pending on
every repeat. A later stage can use this status and the current report's
record or the original batch to identify work for resource inspection.
The ledger contains event keys and status, with no resource target details.

| Persistent statistic | Counts |
| --- | --- |
| `input_events` | Entries supplied, including repeats. |
| `in_batch_duplicates` | Repeated entries collapsed within this batch. |
| `previously_processed_events` | Unique records already in the ledger with a matching fingerprint. |
| `newly_evaluated_events` | Unique records routed for the first time, including ignored, unsupported, and snapshot-required outcomes. |
| `new_event_checks_evaluated` | Newly routed records on which an event detector ran. |
| `newly_emitted_findings` | Findings from newly routed records. |
| `unresolved_snapshot_required_events` | Unique records in this report with pending snapshot work, including previously processed records. |

| Exit code | Persistent replay meaning |
| --- | --- |
| `0` | Committed replay with zero new findings. Snapshot work can still be pending. |
| `1` | Committed replay with one or more new findings. |
| `2` | Usage, input, approval, evaluation, conflict, or ledger error. Diagnostics go to stderr and stdout is empty. |

The ledger commits before the CLI writes the report. A crash or output
failure after commit can prevent delivery of the findings, and retrying
against the same ledger suppresses them. Keep the original input and capture
reports needed for review. Recovering original findings requires re-evaluation
under the original semantics and approvals, such as a stateless run. New
replays can use the version 2 durable mode described below.

### Durable replay and outbox

Use `replay --durable-db PATH` with the same JSON batch format and
persistent report fields described above. This option requires a trusted
[account-scoped approval file](approval-schema.md). The whole batch is
validated before the database is opened. The first run commits event
status, new findings, and one delivery record per finding in a single
transaction. A duplicate with the same fingerprint reports its stored
status and emits no new findings. Conflicting content rejects the whole
batch. Pending snapshot status survives a restart, and the replay report
or original batch provides target details.

Use a new path or an existing compatible version 2 database. The
`--state-db` and `--durable-db` options are mutually exclusive. Existing
version 1 ledgers retain their original behavior through `--state-db`.
Starting a new durable database and replaying retained inputs evaluates
them against the supplied approvals and current detectors. A version 1
ledger has no stored finding bodies or delivery history to import.
Replay uses the same exit codes as persistent replay.

```sh
uv run --offline --locked sentinelops outbox status --db PATH
uv run --offline --locked sentinelops outbox drain --db PATH --limit 10 --mock ack
```

`status` prints a JSON object with counts for `pending`, `in_flight`,
`acknowledged`, and `failed`. Both commands require an existing version 2
database. `drain` writes one JSON line per mock attempt with the delivery
ID, attempt number, event key, finding ID, and finding payload. A final JSON
line reports attempts, acknowledgements, scheduled retries, terminal
failures, lost leases, and expired final leases. The mock writes to stdout
locally. Its required `--mock` option selects `ack` (accept), `retry`
(try again after five seconds), or `reject` (fail immediately).
`--limit` defaults to 10 and accepts 1 through 1000. It bounds sends and
separately bounds the number of expired final leases marked failed.

| Exit code | Outbox meaning |
| --- | --- |
| `0` | Status succeeded, or the drain had no retry, new terminal failure, or lost lease. It may have found no eligible deliveries. |
| `1` | The drain scheduled a retry, lost a lease, or marked a delivery failed. |
| `2` | Usage or database error. A drain can already have emitted earlier attempts and committed their results before a later database error. |

An attempt has a 30-second lease. Run another drain after lease expiration
to recover interrupted attempts. A drain checks the lease at settlement
authorization, using time sampled after SQLite acquires its write lock.
Settlement at the exact expiry boundary is rejected. A transaction
authorized during the lease can finish committing after it expires.
Three attempts are allowed, including abandoned claims. A subsequent drain
records an expired final attempt as a terminal failure. Failed records
remain visible in status. Use this SQLite query to inspect their finding
payloads and failure reasons.

```sql
SELECT o.delivery_id, o.attempt, o.failure_reason, f.finding_id, f.payload
FROM outbox AS o JOIN findings AS f USING (finding_id)
WHERE o.state = 'failed'
ORDER BY o.delivery_id;
```

Delivery is at least once within the retry policy. A destination may receive
the same stable delivery ID more than once, and terminal failure can
end attempts without a confirmed acknowledgement. Durable replay performs
event checks. The Lambda-compatible handler independently supports mocked
resource-state discovery. [Offline demo](../README.md#durable-replay-and-offline-outbox-demo) ·
[Transactional outbox ADR](adr/0005-transactional-outbox.md)

## Local Lambda invocation

Use the Python 3.12 uv environment from the repository root.

```sh
SENTINELOPS_APPROVALS_FILE=examples/events/lambda/approvals.json \
  uv run --offline --locked python scripts/invoke_lambda.py \
  examples/events/lambda/approved-account.json \
  examples/events/lambda/other-account.json \
  examples/events/lambda/multiple-findings.json \
  examples/events/lambda/snapshot-required.json
```

The harness invokes the function once per file. It prints one JSON result
per successful call to stdout and structured logs to stderr. The
two-argument entry point is `sentinelops.lambda_handler.lambda_handler`.
Supply exactly one decoded JSON object using the
[supported EventBridge envelope](#raw-records-and-envelopes). The same
validated CloudTrail management fields and route table apply. Raw records,
arrays, SQS batches, and HTTP wrappers are outside the contract. Strict
envelope validation rejects extra top-level keys. Unconsumed fields inside
`detail` may carry JSON metadata and have no effect on approval decisions.

Approval configuration comes from `SENTINELOPS_APPROVALS_FILE`. The application
loads that trusted UTF-8 file for each invocation. Approval schema version 1 is
required, even when the event has no IAM attachment. Supply an explicit
empty list when no attachments are approved.

The result has an `event` object with CloudTrail event ID, EventBridge
delivery ID, recipient account, Region, source, and API name. `outcome`
describes the operation as `success`, `failed`, or `unknown`. `status`
and `event_checks_evaluated` use the replay routing semantics when
resource discovery is disabled. [Replay routing](#routing-and-report)
`findings` uses the scan finding schema. `snapshot_work` is null unless
state checks remain pending. An S3 hint includes `resource_type` and
`bucket_name`. An EC2 hint includes `resource_type`, `group_id`, and
`group_name`. Unavailable hints are null. The event identity and API name
remain available for later correlation. The response is a JSON-serializable
object without HTTP fields.

| Failure | Function behavior |
| --- | --- |
| Invalid event or conflicting envelope metadata | Raises `InvalidEventError` before policy evaluation. |
| Missing, unreadable, malformed, or legacy approvals | Raises `ApprovalConfigurationError`. Configuration is loaded before checking the event. |
| Unexpected processing failure | Raises `EventProcessingError` at the invocation boundary. The public message omits underlying exception details. Direct calls to `process_event` propagate unexpected failures from the evaluator. |

The harness exits nonzero if loading a fixture or invoking the function
raises. Unsupported and ignored events are successful classifications.
Runtime logs include status, finding count when available, and a
SHA-256 hash of the validated event key on success. A UUID-shaped
`context.aws_request_id` is included when available. Logs omit raw input,
approval paths, finding evidence, and caller attributes. Findings can
contain caller evidence and require access controls where stored or shared.

Cloud integration must restrict invocation sources and protect the trusted
configuration. Treat invalid input as permanent and quarantine it for
review. Alert operators on configuration failures and bound retries for
internal failures. Configure failure handling according to the invocation
mode. Asynchronous Lambda invocations need a separate durable mechanism
for consuming successful results and pending work. The local handler opens
no ledger and evaluates repeated deliveries independently. [Lambda Python handlers](https://docs.aws.amazon.com/lambda/latest/dg/python-handler.html)
[AWS retry behavior](https://docs.aws.amazon.com/lambda/latest/dg/invocation-retries.html)

### Mocked resource discovery

From the repository root in Bash, run the ten example invocations against
the trusted inventory at a fixed evaluation time.

```sh
SENTINELOPS_APPROVALS_FILE=examples/events/lambda/approvals.json \
SENTINELOPS_SNAPSHOTS_FILE=examples/resource-snapshots/inventory.json \
  uv run --offline --locked python scripts/invoke_lambda.py \
  --evaluation-time 2026-04-05T16:00:00Z \
  examples/events/discovery/{ec2-compliant,ec2-public-ingress,s3-compliant,s3-findings,s3-missing,s3-stale,s3-other-region,s3-denied,s3-provider-error,root-and-ec2-findings}.json
```

An unset or blank `SENTINELOPS_SNAPSHOTS_FILE` disables discovery. Otherwise
only successful events routed to `snapshot_required` can run resource
checks. The handler uses the current UTC time unless the local harness or
direct processing caller supplies a fixed evaluation time. Every example
uses synthetic state. [Inventory schema and freshness rules](snapshot-schema.md)

When discovery is configured, the handler adds `origin` to findings
(`activity` or `resource_state`) and returns `resource_discovery`.
That field is null when the router did not request a snapshot. Otherwise
it contains `status`, `finding_count` for resource-state findings, and
`captured_at` for evaluated or stale snapshots. The capture time is null
for other outcomes. `event_checks_evaluated` continues to describe
activity checks. Activity findings precede state findings in the result.

| Discovery status | Meaning |
| --- | --- |
| `evaluated_no_findings` | A matching usable snapshot was retrieved and the detector emitted zero findings. |
| `evaluated_with_findings` | A matching usable snapshot was retrieved and produced one or more findings. |
| `unresolved_target` | The routed event lacks a usable group ID or bucket name. |
| `missing_snapshot` | No entry exists for the requested type and ID. |
| `scope_mismatch` | The type and ID exist only outside the requested account or Region. |
| `invalid_snapshot` | The inventory is invalid, the returned resource identity or type contradicts the lookup, or the capture time is invalid. |
| `stale_snapshot` | The capture predates the event or exceeds the 24-hour age limit. |
| `access_denied` | The fixture simulates denied resource access or the file cannot be read due to permissions. |
| `provider_error` | The fixture simulates provider failure, the provider raised an exception, or the inventory file could not be read for another reason. |

The evaluated outcomes set the top-level `status` to `evaluated` and
clear `snapshot_work`. All other attempted discovery outcomes keep
`snapshot_required` and retain the work hints. An unresolved result can
still contain activity findings. Logs add `resource_discovery_status`
(`not_applicable` when discovery was unnecessary), `activity_finding_count`,
and `resource_state_finding_count`. Logs omit snapshot content and inventory
paths. These outcomes return normally from the function for local inspection.
The `sentinelops replay` CLI does not read the discovery environment variable.
