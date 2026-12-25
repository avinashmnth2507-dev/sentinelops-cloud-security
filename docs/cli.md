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

Supply approvals independently of the inventory and its event producers. A
trusted approval file has the sole key `ApprovedAttachments`. Its entries
identify a principal type, principal name, and managed policy ARN. An explicit
`{"ApprovedAttachments": []}` approves nothing. An event field claiming
approval has no effect. See the [approval rules](architecture/overview.md#attachment-approval-configuration).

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

Both paths are required. Replay accepts one UTF-8 JSON array, including an
empty array. Every member is a raw synthetic CloudTrail management record or
a supported EventBridge envelope. CloudTrail log files with a `Records`
wrapper and LookupEvents responses are outside this format.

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
the entire batch. Envelope metadata does not enter that comparison. This
deduplication is in memory for one batch and provides no persistent or
distributed exactly-once processing.

| Statistic | Counts |
| --- | --- |
| `input_events` | Entries supplied, including repeats. |
| `duplicates` | Repeated entries collapsed after validation. |
| `evaluated_events` | Unique records on which an event detector ran, even if it produced no finding. |
| `unsupported_events`, `snapshot_required_events`, `ignored_events` | Unique records with the respective status. A snapshot-required record can also contribute to `evaluated_events`. |
| `findings` | Total findings. One event can contribute more than one. |

The required trusted approval file uses the existing `ApprovedAttachments`
schema. Event-supplied approvals have no effect. Entries match principal
type, principal name, and policy ARN. The tuple has no recipient-account
field, so an entry using an AWS-managed policy ARN can match the same
principal type and name in multiple accounts. Scope the batches and
allowlists to the accounts and approvals you intend to review. Replay
does not establish live or historical multi-account authorization.

| Code | Meaning |
| --- | --- |
| `0` | Valid batch with zero findings. The report can still include records that require further evaluation. |
| `1` | Valid batch with one or more findings. |
| `2` | Invalid usage, input, or approval configuration. Diagnostics go to stderr and stdout is empty. |

Zero findings applies only to the event checks performed. Replay uses
local files and has no live EventBridge ingestion, deployed Lambda
function, or resource state discovery.
