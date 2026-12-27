# Architecture overview

## Implemented local scanner

All scan modes share the UTF-8 JSON loader, the typed
`Detector[Resource, Evidence]` contract, and immutable `Finding` and
`Severity` models. The CLI loads and validates the entire fixture before
evaluation. It writes findings to stdout as JSON by default or as a terminal
table with severity counts. It exits with code 0 for no findings
or 1 for findings. Invalid or unavailable fixture data, unreadable input, and
usage errors produce diagnostics on stderr and exit code 2 with empty stdout.
Fixture validation rejects duplicate JSON keys. The scanner implements all
twelve policies in the [initial catalogue](../../policies/README.md) and
performs detection only. The CLI reads supplied local fixtures. It does not
consume live CloudTrail, EventBridge, or AWS API data.

### Unified inventory

The [version 1 inventory envelope](../cli.md#inventory-schema-version-1)
requires five sections. The inventory loader reads the file once, validates
the envelope, and passes the section arrays to the same parsers used by the
single-service modes. The CLI validates the separate trusted IAM attachment
allowlist before evaluation, including when the IAM event array is empty.

The orchestrator receives a typed inventory and invokes
`NetworkDetector`, `S3Detector`, `IAMPolicyDetector`, `IAMEventDetector`,
and `CloudTrailDetector` in section order. Each detector keeps its own
identifier and finding order. The orchestrator keeps the first instance of
each identical finding. Finding equality includes policy ID and evidence,
so an event can trigger multiple policies and distinct event IDs targeting
the same trail can each produce findings. Each event section validates and
deduplicates its records independently. For example, a CloudTrail logging
event supplied in both sections may trigger an IAM root activity finding
and a CloudTrail logging finding.

Scope, completeness, and provenance depend on the snapshots and completed
events supplied by the operator. Static snapshots supply the observed
configuration and events describe recorded activity. The scan runs offline.

### EC2 security groups

`sentinelops scan --input PATH` reads EC2 security group data from a local
UTF-8 JSON file. The loader accepts a single group object, an array of groups,
or a complete `DescribeSecurityGroups` response with `SecurityGroups`. Each
group requires a nonblank `GroupId` and an explicit `IpPermissions` array.
An empty array represents no ingress rules. A non-null `NextToken` on the
response is an error because the input may omit groups.

The loader validates the entire fixture before evaluation. Every ingress
permission must specify a protocol and at least one source. It validates
CIDRs and address families in `IpRanges` and `Ipv6Ranges`, and requires
identifiers for sources in `UserIdGroupPairs` and `PrefixListIds`. Optional
source arrays may be absent. TCP and UDP use integer port bounds from 0 to
65535, inclusive. ICMP and ICMPv6 use type and code fields, which may both be
omitted for ICMPv6. The loader accepts standard protocol names and decimal
numbers supplied as strings or integers. For the supported fixture format,
`tcp` and protocol number `6` both use the supplied TCP bounds. Protocol
`-1` covers all protocols and ports. [EC2 ingress permission fields](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IpPermission.html)

The network detector implements `Detector[SecurityGroup, IngressEvidence]`.
It evaluates normalized permissions and returns immutable findings with typed
severity and ingress evidence. Normalization uses `ipaddress` to validate and
canonicalize CIDRs. The policies match only `0.0.0.0/0` and `::/0`. Public
IPv4 TCP port 22 triggers NET-001 and port 3389 triggers NET-002. Public IPv6
TCP port 22 or 3389 triggers NET-004. All three are HIGH. All-protocol public
ingress triggers CRITICAL NET-003 for either address family.

The loader merges ingress permissions for repeated `GroupId` values in a
fixture. The detector emits one finding per group and policy, combining
matching ports or address families in the evidence. NET-003 suppresses TCP
findings for the same group and address family. For example, unrestricted
IPv4 all-protocol ingress leaves an IPv6 TCP finding visible. Evidence
contains the canonical `cidr`, normalized `protocol`, and matched TCP
`ports`. The `ports` value is `null` for all-protocol ingress.
Findings are ordered by resource ID and policy ID, with IPv4 before IPv6 in
dual-stack evidence and matched TCP ports in ascending order.

The network scanner validates the fields it consumes and ignores unrelated
metadata and egress rules. Source reference expansion, CIDR aggregation,
route table evaluation, and actual network reachability are outside its scope.

### S3 bucket snapshots

`sentinelops scan --resource-type s3 --input PATH` accepts one bucket object
or an array of bucket objects. An empty array represents an empty inventory.
The synthetic schema combines separately observed settings for a
general-purpose bucket.

- `BucketName` is a required nonblank string.
- `PolicyStatus.IsPublic` is a required boolean supplied by the fixture.
- `PublicAccessBlockConfiguration` is required. An object must supply all
  four boolean settings. An explicit JSON `null` represents a confirmed
  absence of the bucket-level configuration.
- `Versioning.Status` is required. `Enabled` and `Suspended` represent
  those observed states. `Unversioned` is the fixture's explicit marker
  for confirmed never-enabled versioning.

The loader validates supported fields and ignores unrelated metadata.
Missing fields, partial objects, incorrect types, and unknown states fail
validation. A missing observation cannot be reported as compliant.
Repeated bucket names with identical normalized settings collapse to one
snapshot. Conflicting snapshots for the same name fail validation.

`S3Detector` implements `Detector[S3Bucket, S3Evidence]` and emits at most
one finding per bucket and policy. Findings are ordered by bucket name and
then policy ID. Evidence uses `field` and `observed` pairs.

| Policy | Severity | Example evidence |
| --- | --- | --- |
| S3-001 | CRITICAL | `{"field": "PolicyStatus.IsPublic", "observed": true}` |
| S3-002 | HIGH | `{"field": "PublicAccessBlockConfiguration.IgnorePublicAcls", "observed": false}` |
| S3-003 | MEDIUM | `{"field": "Versioning.Status", "observed": "Suspended"}` |

S3-002 lists disabled settings in the order `BlockPublicAcls`,
`IgnorePublicAcls`, `BlockPublicPolicy`, and `RestrictPublicBuckets`.
Confirmed absence produces one entry for `PublicAccessBlockConfiguration`
with an observed value of `null`.

S3-001 consumes a policy classification without evaluating policy documents
or determining effective internet access. S3-002 covers bucket-level settings
only. Account-level Block Public Access, ACLs, and other access controls are
outside detector scope. S3-003 enforces the SentinelOps data-protection policy.

```sh
uv run --offline --locked sentinelops scan --resource-type s3 --input examples/s3-buckets/noncompliant.json
```

### IAM policy snapshots and activity events

Both IAM modes accept a single object or an array of objects. An empty array
represents an empty inventory or event batch. The CLI validates the entire
input and any required approval configuration before evaluating records.
Repeated IDs collapse when the normalized records agree. Differences in
retained fields for the same ID fail validation. Event error messages contribute
to the outcome and are discarded. Incomplete targets on failed requests are
discarded after validation. Record order is independent
of input order. Findings use the snapshot ID or event ID as `resource_id`
and are ordered by that ID, then by policy ID.

#### Static policy snapshots

| Field | Accepted values |
| --- | --- |
| `PolicyId` | Required nonblank identifier for the supplied snapshot. |
| `PolicyDocument` | Required JSON object with `Statement` and optional `Version` and `Id`. When supplied, `Version` must be `2008-10-17` or `2012-10-17`. `Id` is a nonblank string. |
| `PolicyDocument.Statement` | One statement object or a nonempty array of statement objects. |
| Statement `Effect`, `Sid` | `Effect` must be `Allow` or `Deny`. Optional `Sid` is a nonblank string. |
| Statement action and resource | Exactly one of `Action` or `NotAction` and exactly one of `Resource` or `NotResource`. Each is a nonblank string or a nonempty array of such strings. Surrounding whitespace is invalid. |
| Statement `Condition` | Optional nonempty object mapping operators to nonempty objects. Condition keys map to strings, booleans, finite numbers, or nonempty arrays of those values. |
| Statement principal | Optional `Principal` or `NotPrincipal`. Use `"*"` or a nonempty object with `AWS`, `Federated`, `Service`, or `CanonicalUser` keys and string or string-array values. |

Unknown document and statement fields fail validation. The loader validates
structure and normalizes action and resource lists as sets. Statement order
is retained because it determines evidence positions. Additional snapshot
metadata is ignored.

`IAMPolicyDetector` reports one HIGH IAM-001 finding per matching document,
with one evidence entry per matching statement. Each entry gives the
zero-based statement index, optional SID, and the two literal wildcard
values. A service-scoped wildcard such as `s3:*` does not match. The scan
checks each statement in isolation. It does not determine effective
administrative access or evaluate explicit denies, permission boundaries,
service control policies, conditional permissions, `NotAction`, `NotResource`,
principals, or other IAM policy evaluation mechanisms. It does not validate
whether AWS recognizes each action, resource, or condition operator.

```sh
uv run --offline --locked sentinelops scan --resource-type iam-policy --input examples/iam-policies/noncompliant.json
```

#### Activity events

| Field | Accepted values |
| --- | --- |
| `eventID`, `eventSource`, `eventName` | Required nonblank strings. |
| `eventTime` | Optional nonblank string used when checking repeated event IDs. |
| `userIdentity` | Required object. Optional `type`, `accountId`, `arn`, and `principalId` are nonblank strings when supplied. `accountId` must have 12 digits. |
| `errorCode`, `errorMessage` | Optional nonblank strings. Either field marks a failed event. Completed API fixtures without either field represent success. |
| `responseElements.ConsoleLogin` | For `signin.amazonaws.com` `ConsoleLogin`, the explicit result is `Success` or `Failure`. An absent result and absent error fields yield `unknown`. An explicit success alongside an error field is invalid. |
| `requestParameters` | Successful supported attachments require an object with `roleName`, `userName`, or `groupName` as appropriate, plus `policyArn`. A failed attachment may omit parameters or use `null` or a partial object. Any supplied target fields in that object are validated. |

IAM-002 requires the literal identity type `Root` and a valid account ID. If
the root ARN is supplied, it must agree with that account ID. A username,
ARN alone, or role session context cannot establish root identity. The finding
includes the event ID, source, name, identity type, account ID, and outcome.
Actor ARN, principal ID, source IP, error messages, and raw request payloads
are omitted from the evidence.

IAM-003 checks successful `AttachRolePolicy`, `AttachUserPolicy`, and
`AttachGroupPolicy` events from `iam.amazonaws.com`. Evidence contains the
event ID and name, attachment target type and name, managed policy ARN,
and outcome. A failed root attachment can still produce IAM-002.
Other operations and unrelated event metadata are outside these checks.

```sh
uv run --offline --locked sentinelops scan --resource-type iam-event --input examples/events/iam/noncompliant.json --approvals examples/events/iam/approvals.json
```

#### Attachment approval configuration

The IAM event scanner, inventory scanner, and replay take a trusted
`--approvals` file. The Lambda-compatible handler loads the approval file
from deployment configuration and requires the versioned account-scoped
format. Scoped matching combines the explicitly validated recipient
account and the exact principal type, principal name, and policy ARN.
The caller account and policy owner account are separate fields. See the
[approval schema](../approval-schema.md) for validation and legacy CLI scope.

### CloudTrail logging activity

`sentinelops scan --resource-type cloudtrail-event --input PATH` accepts a
single completed synthetic management event object or an array of such records.
An empty array is valid. Raw CloudTrail log files with a `Records` wrapper,
CloudTrail LookupEvents responses, and EventBridge envelopes are outside the
fixture format.

| Field | Accepted values |
| --- | --- |
| `eventID` | Required identifier using ASCII letters, digits, hyphens, or underscores. CloudTrail UUIDs fit this format. |
| `eventSource`, `eventName` | Required dotted service hostname and API name. API names start with an ASCII letter and can contain ASCII letters, digits, and underscores. Policy matching is case-sensitive. |
| `requestParameters.name` | Required for successful in-scope calls. Accepts a concrete trail name or `arn:<partition>:cloudtrail:<region>:<account>:trail/<name>`. Names use 3–128 ASCII letters, digits, dots, underscores, or hyphens with alphanumeric endpoints, no adjacent punctuation, and no IPv4-style names. The ARN requires an AWS partition, Region identifier, and 12-digit account ID. |
| `recipientAccountId`, `awsRegion`, `eventTime` | Optional. If supplied, require a 12-digit account ID, an AWS Region identifier such as `us-east-1`, and a nonblank timestamp string respectively. |
| `userIdentity` | Optional object. If supplied, `type`, `accountId`, `arn`, and `principalId` are nonblank strings. Account IDs require 12 digits. The ARN must be a concrete AWS ARN and agree with the actor account ID when both specify an account. Root identities require an account ID and a matching root ARN if the ARN is supplied. |
| `errorCode`, `errorMessage` | Optional nonblank strings. Either marks a failure. Without either, the completed-call fixture represents success. |

The CloudTrail loader shares identity and completed-call outcome validation
with IAM. A failed matching operation may omit `requestParameters`, use
`null`, or supply a partial object. In that object, any `name` supplied must
still be valid. Unrelated operations are checked for common event fields and
can use their own request shapes. `responseElements` and other unconsumed
metadata are ignored. A null response is normal for completed void calls.

The shared record loader compares parsed records and collapses repeated
IDs when retained fields agree. A difference in any retained field, such
as a different target, caller, or outcome, causes a fixture error. Error
messages affect the outcome and are discarded. Error codes remain in the
parsed record. Duplicate comparison ignores unconsumed metadata and keeps
trail names and ARNs as supplied. Two operations on one trail with different
event IDs remain distinct.

`CloudTrailDetector` reports one CRITICAL finding per successful in-scope
event in ascending event ID order. Only the exact source
`cloudtrail.amazonaws.com` with `StopLogging` or `DeleteTrail` can match.
LOG-001 records a successful stop-logging call. LOG-002 records a successful
trail deletion. Both use the supplied target as `resource_id`. Evidence
contains the target, event ID, name, source, outcome, and available time,
recipient account, Region, and caller identity fields. Missing optional
evidence is `null`. The recipient account comes from the event and remains
distinct from the caller account. The recorded Region describes the event.
A supplied trail ARN retains its embedded account and Region.

Successful operations establish only what the supplied event records. The
detector cannot determine current logging status, whether other trails are
operating, or whether an administrator authorized the event. It does not
authenticate fixture provenance or check current log delivery. Recommendations
are for operator review. The scanner performs no remediation.

## Offline event replay

`sentinelops replay` is a second entry point into the existing detectors
alongside the snapshot and event sections of the inventory scanner. The
pipeline reads UTF-8 JSON, validates the independent approval file, and
normalizes every entry before routing. See the [replay reference](../cli.md#replay)
for the supported formats.

- `normalized_events` validates the raw or wrapped record and constructs
  immutable event and delivery metadata models. It reuses the IAM and
  CloudTrail parsers for caller, outcome, attachment, and trail validation.
  CloudTrail recipient account, caller account, and EventBridge account
  have separate fields. The supported wrapper requires its account and
  Region to match the CloudTrail recipient and Region. An unrelated caller
  account can be valid for a cross-account action.
- The batch uses the CloudTrail recipient account, Region, and ID as its
  deduplication key. Complete parsed CloudTrail JSON content must agree
  after object-key ordering is canonicalized. Delivery metadata is excluded
  from comparison and retained separately. The batch is rejected on any
  invalid or conflicting record, before any policy evaluation. Unique
  records are routed in ascending key order.
- `replay.EventRouter` passes normalized activity to `IAMEventDetector`
  and `CloudTrailDetector` as applicable. A root StopLogging event can
  produce both IAM-002 and LOG-001. The router only needs the explicit
  root identity marker to route root checks across services. The attachment
  detector always uses the independently supplied approval configuration.
- Successful changes to supported EC2 security group and S3 bucket
  settings are marked `snapshot_required`. The applicable state policies
  still need observed resource snapshots. Event checks can run independently
  of state checks, so a root security group change can be both evaluated
  and snapshot-required.
- `replay` reports results per unique event, including separate status,
  whether an event detector ran, and the resulting findings. No AWS calls,
  deployment, notifications, or remediation occur. Input provenance is
  supplied by the operator.

### Local event ledger

Stateless replay uses the validated batch alone. Persistent replay takes an
`EventLedger` protocol from `event_ledger`, with an atomic transaction that
supports key lookup and record insertion. The CLI constructs
`SQLiteEventLedger`. Replay owns routing, fingerprint comparison, and report
assembly. A future DynamoDB adapter would need to preserve isolation across
the entire batch and the same commit and error semantics.

SQLite uses a SentinelOps `application_id` and schema `user_version` 1.
The `evaluation_context` singleton stores a replay semantics version and a
SHA-256 fingerprint of sorted, validated approval tuples. The
`processed_events` table uses `(recipient_account, region, event_id)` as its
composite primary key and stores the SHA-256 fingerprint of canonical
CloudTrail JSON, the routing status, and whether event checks ran. Its
context is implicit in the singleton. Payloads, caller details, delivery
metadata, resource hints, approval tuples, and findings stay out of the
database. Scoped approval fingerprints include the schema version and
recipient-account semantics. Existing legacy fingerprints are preserved
and require a separate ledger path when switching to scoped approvals.

After validating the whole input and approval file, replay opens a single
`BEGIN IMMEDIATE` transaction. Schema initialization, context checks,
existing-record lookups, local detector evaluation, and inserts share that
transaction. Every fingerprint conflict is checked before routing. SQLite
serializes writers, so a concurrent replay either waits and observes the
committed results or fails after the busy timeout. Evaluation, insertion, or
commit failures roll back staged changes. A failed first run can leave an
empty database file for retry. Persistent replay builds the response from
committed outcomes and emits findings only for newly evaluated events.

An entry indicates that replay classified the event and ran applicable event
checks. `snapshot_required` records still need resource-state inspection,
including when the CLI reports `previously_processed`. A later stage can
query the status by event identity and use retained input or report records
for target hints. The current replay has no snapshot completion transition.
Each report counts pending work only for its submitted batch. See the
[ledger decision record](../adr/0002-local-event-ledger.md) for versioning,
limits, and the post-commit delivery gap.

### Durable event processing and outbox

Durable replay uses the same batch validation, account-scoped approval
matching, event keys, fingerprint checks, and routing. A separate
version 2 SQLite database implements the `DurableEventStore`,
`FindingsStore`, and `DeliveryStore` contracts. Each replay transaction
commits the event status, immutable finding JSON, and one outbox row per
finding. Failed transactions roll back all three. If the CLI stops after
commit, the report can be lost while the findings remain available to the
outbox. Duplicate replay preserves status, including `snapshot_required`,
without adding findings or outbox rows.

The worker commits one lease before invoking a destination and settles
the result in another transaction. The delivery ID stays stable across
attempts. The worker samples time under the SQLite write lock. A
conditional update authorizes settlement only for the current in-flight
attempt with a lease that expires strictly after the sampled time.
A later drain can reclaim expired leases up to the attempt limit.
Destination acknowledgement marks delivery complete. Retry
responses and destination exceptions schedule another attempt or reach
terminal failure, and explicit rejection fails immediately. Failed rows and
finding payloads remain available for inspection.

The outbox provides at-least-once delivery semantics with bounded retries
and a single logical destination. Acceptance followed by a crash before
acknowledgement can result in duplicate delivery. The CLI destination is a
local stdout mock. Snapshot discovery and completion remain independent
of durable replay. Version 1 and version 2 databases require separate
paths. [Transactional outbox ADR](../adr/0005-transactional-outbox.md)

## Local Lambda-compatible processing

`lambda_handler` loads a trusted account-scoped approval file selected by
`SENTINELOPS_APPROVALS_FILE`. It uses `process_event` to validate one
synthetic EventBridge envelope, construct the existing replay router, and
evaluate the same event detectors as replay. The processing function
accepts trusted approvals, a router factory and an optional
`ResourceSnapshotProvider`. Snapshot-required results carry pending work
and target hints until discovery evaluates a usable snapshot. The response
preserves findings from activity checks throughout that work.

The two-argument handler runs locally without AWS APIs or a ledger. The
log records processing status, finding counts, and correlation identifiers
without including event, snapshot, or finding payloads.
Invalid inputs, invalid configuration, and unexpected failures raise
exceptions. See the [local handler reference](../cli.md#local-lambda-invocation)
and [decision record](../adr/0003-lambda-compatible-event-processing.md).

### Mocked resource-state discovery

The handler can select `FixtureSnapshotProvider` through the trusted
`SENTINELOPS_SNAPSHOTS_FILE` environment variable. After ordinary event
routing, the discovery evaluator calls the read-only provider contract
with an exact account, Region, type, and resource ID. A validated capture
must be within the 24-hour evaluation window and at or after the event
time. Scope mismatches, stale state, malformed configuration, and provider
failures leave work pending. No request parameter acts as resource state.

The evaluator runs `NetworkDetector` for EC2 or `S3Detector` for S3.
Those are the same validators and detectors used for offline scanning.
The detectors aggregate matching evidence per policy and resource.
Activity findings keep their provenance, including root activity on the
same delivery. An evaluated snapshot describes the simulated state at its
capture time only. Replay runs event checks independently of this lookup
path. [Snapshot schema](../snapshot-schema.md) · [Discovery decision](../adr/0004-mocked-resource-state-discovery.md)

## Planned event intake and evaluation

Future adapters can use the local replay models for CloudTrail activity
and the existing resource models for AWS Config snapshots. Production intake
would need to establish provenance, select a retry and failure-handling
policy, and persist results and snapshot work before acknowledging
processing. A live snapshot provider would need trusted resource identity
and the correct account and Region access. Durable state and notification
adapters need explicit ownership of deduplication and delivery retries.
The local CLI and inventory envelope remain usable as offline fixtures
for that work.

1. AWS Config configuration item changes arrive through Amazon EventBridge.
   Rules route selected resource events to an Amazon SQS queue for buffering.
2. A detector AWS Lambda function consumes messages, validates the event
   schema, and normalizes the resource identity and observed configuration.
   Versioned policies evaluate the normalized state and produce findings.
3. Amazon DynamoDB stores findings and workflow transitions. Deduplication keys
   and conditional writes protect against repeated delivery. A dead-letter
   queue captures messages that exhaust their retries.

## Planned controlled remediation

Automatic remediation is disabled by default. A separate workflow would require
an explicit policy opt-in and an auditable, scoped approval before dispatching
a supported action. A dedicated worker with narrowly scoped IAM permissions
would re-read the resource and verify preconditions immediately before applying
the change. It would then verify the resulting state and record the outcome.
Detection roles would have read-only access to any AWS resources they inspect.

Each workflow transition would record the event and resource identifiers,
policy version, actor or service identity, approval, and verification outcome
as applicable. Logs in Amazon CloudWatch would use correlation identifiers and
omit secrets and sensitive payload fields.

## Local development

Run `make setup` to set up the Python 3.12 uv environment. Scan the synthetic
examples with `uv run --offline --locked sentinelops scan --input PATH`,
using a file from `examples/security-groups`, or select another scan mode
from the sections above.
Run `make test` for smoke, policy, validation, and CLI tests with coverage.
Run `make lint` and `make format-check` to check source files with Ruff.
