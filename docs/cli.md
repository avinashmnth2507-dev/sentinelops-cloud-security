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
