# SentinelOps

SentinelOps scans local AWS EC2 security group, S3 bucket, IAM policy, and
CloudTrail-style IAM and logging activity JSON fixtures. All scans use
supplied local files. SentinelOps also replays synthetic CloudTrail management
events from JSON batches, including supported EventBridge-style envelopes.
The scanner runs with Python 3.12 and standard-library dependencies.
It performs detection only and requires no AWS account, credentials, or
container runtime.

## Implemented and tested locally

- All twelve local detection policies for EC2 ingress, S3 storage, IAM, and
  CloudTrail logging.
- A Python 3.12 CLI for unified inventory scans with JSON findings and an
  optional terminal table.
- Offline event replay with per-event findings and snapshot requirements.
  Replay deduplicates events within each batch and can use a local SQLite
  ledger to deduplicate across runs.
- Durable replay commits event status, findings, and outbox records together.
  An offline mock demonstrates delivery acknowledgements and retries.
- Scan and ordinary replay accept legacy and account-scoped IAM approval
  files. Durable replay requires account-scoped approvals.
- The Lambda-compatible handler requires account-scoped approvals. The
  handler and its mocked EC2 and S3 resource discovery have only been tested
  locally with synthetic events and snapshots.

## Engineering Evidence

These screenshots capture local runs against synthetic AWS inventory, events,
and resource snapshots. The Lambda-compatible handler, mocked EC2 and S3
discovery, SQLite ledger, and mock outbox delivery were tested locally.
Live AWS deployment remains planned.

### Security detection

The unified scan reported 15 findings across 12 policies in four security
domains. Exit code `1` indicates that the scan found policy violations.

![Local synthetic inventory scan showing 15 findings across 12 policies](docs/screenshots/detection/unified-synthetic-inventory-report.png)

### Event processing and deduplication

The same synthetic batch was replayed twice against a local SQLite ledger.
The second run recognized all 11 previously processed events, emitted zero new
findings, and continued to report two pending snapshots.

![Two local replay runs showing 11 previously processed events and zero new findings on the second run](docs/screenshots/event-processing/sqlite-replay-deduplication.png)

### Durable processing and recovery

The durable replay recorded nine findings on the first run and zero new
findings on duplicate replay. In the mock outbox run, a scheduled retry reused
its delivery ID and finding payload. All nine deliveries were acknowledged.

![Mock outbox retry showing the same delivery ID across attempts and nine acknowledged deliveries](docs/screenshots/reliability/outbox-retry-and-acknowledgement.png)

The lease-expiry regression capture records eight passing tests under
controlled SQLite writer contention and the expected failure of the pre-lock
variant. The validation capture records 642 passing tests, 100% statement
coverage, and 99.79% branch coverage.
[Lease-expiry regression](docs/screenshots/reliability/outbox-lease-expiry-under-contention.png) ·
[Local validation](docs/screenshots/validation/durable-processing-quality-checks.png)

The [chronological screenshot index](docs/screenshots/README.md) contains 27
captures covering the project foundation, individual detectors, offline replay,
mocked discovery, early GitHub publication, and durable processing.

## Planned

- Live AWS deployment and resource discovery against AWS APIs.
- Durable cloud event processing.
- Notifications and controlled remediation.

## Scan a fixture

```sh
make setup
uv run --offline --locked sentinelops scan --resource-type inventory --input examples/inventory/noncompliant.json --approvals examples/events/iam/approvals.json
uv run --offline --locked sentinelops scan --resource-type inventory --input examples/inventory/noncompliant.json --approvals examples/events/iam/approvals.json --format table
uv run --offline --locked sentinelops scan --input examples/security-groups/compliant.json
uv run --offline --locked sentinelops scan --input examples/security-groups/noncompliant.json
uv run --offline --locked sentinelops scan --resource-type s3 --input examples/s3-buckets/compliant.json
uv run --offline --locked sentinelops scan --resource-type s3 --input examples/s3-buckets/noncompliant.json
uv run --offline --locked sentinelops scan --resource-type s3 --input examples/s3-buckets/missing-configuration.json
uv run --offline --locked sentinelops scan --resource-type s3 --input examples/s3-buckets/malformed.json
```

The default resource type is `security-group` and the default format is JSON.
A scan with zero findings prints `[]` in JSON. Each finding contains
`policy_id`, `severity`, `resource_id`,
`description`, `evidence`, and `recommended_action`.

The unified scanner runs all five detectors over the records you supply.
Inventory schema version 1 requires arrays for security groups, S3 buckets,
IAM policies, IAM events, and CloudTrail events. It also requires a separate
trusted approval file. The example covers all twelve policy IDs.
An empty section represents zero supplied records. Zero findings describes
the supplied data only. See the [CLI reference](docs/cli.md) for the schema,
ordering, and examples.

| Exit code | Meaning |
| --- | --- |
| `0` | Scan completed with zero findings. Help and version also exit with `0`. |
| `1` | Scan completed with one or more findings. |
| `2` | Invalid command usage, unreadable file, invalid fixture, or invalid approval configuration. Errors go to stderr and stdout is empty. |

## Replay a batch of synthetic events

```sh
uv run --offline --locked sentinelops replay --input examples/events/replay/mixed.json --approvals examples/events/iam/approvals.json
uv run --offline --locked sentinelops replay --input examples/events/replay/no-findings.json --approvals examples/events/iam/approvals.json
uv run --offline --locked sentinelops replay --input examples/events/replay/malformed.json --approvals examples/events/iam/approvals.json
```

Supply a JSON array of raw CloudTrail management records, supported EventBridge
envelopes, or a mixture of both. The JSON report shows which events reached
the IAM or CloudTrail detectors, which EC2 or S3 changes require a current
snapshot, and which events were unsupported or ignored. The mixed example
reports eight findings and two snapshot-required events. The no-findings
example still reports an S3 change that needs a snapshot. Replay exit codes
are `0` for zero findings, `1` for findings, and `2` for input, approval, or
usage errors.

By default, replay deduplicates within the input batch. Add
`--state-db PATH` for a local version 1 ledger, or `--durable-db PATH`
for a version 2 database with findings and an outbox. Both modes deduplicate
across invocations under the same replay semantics and trusted approvals.

### Persistent replay demo

Run the mixed batch twice against a fresh ledger. The two JSON reports
include the full per-event results.

```sh
demo_dir=$(mktemp -d /tmp/sentinelops-replay.XXXXXX)
first_exit=0
uv run --offline --locked sentinelops replay \
  --input examples/events/replay/mixed.json \
  --approvals examples/events/iam/approvals.json \
  --state-db "$demo_dir/replay.sqlite3" > "$demo_dir/first.json" || first_exit=$?
second_exit=0
uv run --offline --locked sentinelops replay \
  --input examples/events/replay/mixed.json \
  --approvals examples/events/iam/approvals.json \
  --state-db "$demo_dir/replay.sqlite3" > "$demo_dir/second.json" || second_exit=$?
printf 'First exit %s\nSecond exit %s\n' "$first_exit" "$second_exit"
```

| Report statistic | First run | Second run |
| --- | ---: | ---: |
| `input_events` | 12 | 12 |
| `in_batch_duplicates` | 1 | 1 |
| `previously_processed_events` | 0 | 11 |
| `newly_evaluated_events` | 11 | 0 |
| `new_event_checks_evaluated` | 8 | 0 |
| `newly_emitted_findings` | 8 | 0 |
| `unresolved_snapshot_required_events` | 2 | 2 |
| Exit code | 1 | 0 |

The same two EC2 and S3 records still require resource snapshots on the
second run. Persistent replay also exits `2` for ledger, context, conflict,
or evaluation errors. See the [CLI reference](docs/cli.md#persistent-replay)
for report fields, approval scope, and recovery considerations.

### Durable replay and offline outbox demo

From the repository root, run the mixed batch twice with a fresh database
and the synthetic account-scoped approvals. Keep `demo_dir` if you want to
inspect the reports and database afterward.

```sh
demo_dir=$(mktemp -d /tmp/sentinelops-outbox.XXXXXX)
db="$demo_dir/durable.sqlite3"
for run in first second; do
  replay_exit=0
  uv run --offline --locked sentinelops replay \
    --input examples/events/replay/mixed.json \
    --approvals examples/events/lambda/approvals.json \
    --durable-db "$db" > "$demo_dir/$run.json" || replay_exit=$?
  printf '%s replay exit %s\n' "$run" "$replay_exit"
done
uv run --offline --locked sentinelops outbox status --db "$db"
retry_exit=0
uv run --offline --locked sentinelops outbox drain --db "$db" \
  --limit 1 --mock retry > "$demo_dir/retry.jsonl" || retry_exit=$?
printf 'Mock retry exit %s\n' "$retry_exit"
sleep 5
uv run --offline --locked sentinelops outbox drain --db "$db" \
  --limit 10 --mock ack > "$demo_dir/ack.jsonl"
uv run --offline --locked sentinelops outbox status --db "$db"
```

The first replay commits 11 events and nine findings and exits `1`.
The second exits `0` with 11 duplicates and no new findings. Both report
two pending snapshots. The mock returns a retry response for one delivery.
After five seconds, the acknowledgement run accepts all nine deliveries,
including a second attempt with the original delivery ID. The final
status shows nine acknowledged deliveries. The account-scoped approvals
leave one more IAM attachment finding than the legacy approvals in the
earlier demo. All commands run locally.

The outbox uses at-least-once delivery semantics with bounded attempts.
If a worker stops after destination acceptance and before committing
the acknowledgement, a later attempt can send the same delivery again. Use the delivery ID
for destination-side deduplication. Findings remain stored after a
terminal failure. Use a separate path for version 1 ledgers.
[CLI reference](docs/cli.md#durable-replay-and-outbox) ·
[Transactional outbox ADR](docs/adr/0005-transactional-outbox.md)

## Invoke the Lambda-compatible handler locally

```sh
SENTINELOPS_APPROVALS_FILE=examples/events/lambda/approvals.json \
  uv run --offline --locked python scripts/invoke_lambda.py \
  examples/events/lambda/approved-account.json \
  examples/events/lambda/other-account.json \
  examples/events/lambda/multiple-findings.json \
  examples/events/lambda/snapshot-required.json
```

The harness calls `sentinelops.lambda_handler.lambda_handler` with each
synthetic EventBridge envelope. Both IAM attachments use the same role and
AWS-managed policy. The event targeting the approved account has zero
findings. The other account triggers IAM-003 even though its caller is from
the approved account. The remaining fixtures exercise multiple findings
and pending snapshot work.

Set `SENTINELOPS_APPROVALS_FILE` to a trusted account-scoped approval file.
Event provenance checks are planned for live deployment.
[Approval schema](docs/approval-schema.md) · [Local handler reference](docs/cli.md#local-lambda-invocation)

### Run the mocked resource discovery examples

```sh
SENTINELOPS_APPROVALS_FILE=examples/events/lambda/approvals.json \
SENTINELOPS_SNAPSHOTS_FILE=examples/resource-snapshots/inventory.json \
  uv run --offline --locked python scripts/invoke_lambda.py \
  --evaluation-time 2026-04-05T16:00:00Z \
  examples/events/discovery/{ec2-compliant,ec2-public-ingress,s3-compliant,s3-findings,s3-missing,s3-stale,s3-other-region,s3-denied,s3-provider-error,root-and-ec2-findings}.json
```

Run the command in Bash from the repository root. The fixtures cover both
clean and violating configurations, missing and unavailable state, freshness
and Region failures, and root activity combined with EC2 findings. Omit
`SENTINELOPS_SNAPSHOTS_FILE` to leave resource inspection pending. Snapshot
discovery is scoped to single-event processing. Replay, including its
SQLite ledger, continues to report pending work independently.

The supplied synthetic snapshots simulate resource discovery and do not
establish real AWS resource state. The fixed evaluation time makes the
examples reproducible. Normal invocations use the current time.
[Snapshot schema](docs/snapshot-schema.md) · [Discovery outcomes](docs/cli.md#mocked-resource-discovery)

## EC2 ingress policies

| Policy | Severity | Matches unrestricted ingress from |
| --- | --- | --- |
| NET-001 | HIGH | IPv4 on TCP port 22 (SSH) |
| NET-002 | HIGH | IPv4 on TCP port 3389 (RDP) |
| NET-003 | CRITICAL | IPv4 or IPv6 on all IP protocols |
| NET-004 | HIGH | IPv6 on TCP port 22, port 3389, or both |

The initial definition of unrestricted access is exactly the canonical CIDRs
`0.0.0.0/0` and `::/0`. The scanner validates CIDRs with Python's
`ipaddress` module and normalizes host bits before matching. TCP ranges use
inclusive bounds and accept `tcp` (case-insensitive), `"6"`, and `6`.
The scanner does not combine CIDR blocks or inspect narrower public ranges,
resolve referenced security groups or prefix lists, or establish effective
network reachability. Egress is outside the scope of the network detector.

Pass a UTF-8 JSON file containing one security group, an array of security
groups, or a complete EC2 response object with a `SecurityGroups` array. Each
group needs `GroupId` and `IpPermissions`. Use an empty `IpPermissions`
array for a group with no ingress. See the architecture overview for the
validation and output details.

## S3 storage policies

| Policy | Severity | Condition |
| --- | --- | --- |
| S3-001 | CRITICAL | The supplied `PolicyStatus.IsPublic` is `true`. |
| S3-002 | HIGH | Bucket-level Block Public Access is explicitly absent or at least one of its four settings is disabled. |
| S3-003 | MEDIUM | Versioning has never been enabled or is suspended under the SentinelOps data-protection policy. |

An S3 fixture contains one bucket object or an array of bucket objects.
Each bucket requires these fields.

| Field | Accepted values |
| --- | --- |
| `BucketName` | A nonblank string used as the resource identifier. |
| `PolicyStatus` | An object with a required boolean `IsPublic`. |
| `PublicAccessBlockConfiguration` | An object with boolean `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, and `RestrictPublicBuckets`, or explicit `null` for confirmed absence. |
| `Versioning` | An object with `Status` equal to `Enabled`, `Suspended`, or the synthetic marker `Unversioned` for confirmed never-enabled versioning. |

Missing or invalid required data fails the entire scan with exit code `2`.
Use `null` for Public Access Block only when its absence is known. Unknown or
unavailable values are fixture errors. The missing-configuration example
reports S3-002 with a `null` observation. The malformed example has a partial
settings object and reports its missing field on stderr.

The noncompliant S3 example prints four findings, including this one.

```json
{
  "policy_id": "S3-002",
  "severity": "HIGH",
  "resource_id": "sentinelops-example-legacy-media",
  "description": "Bucket-level S3 Block Public Access is absent or has disabled settings.",
  "evidence": [
    {"field": "PublicAccessBlockConfiguration.IgnorePublicAcls", "observed": false},
    {"field": "PublicAccessBlockConfiguration.RestrictPublicBuckets", "observed": false}
  ],
  "recommended_action": "Configure all four bucket-level Block Public Access settings as enabled."
}
```

S3-001 reports a policy classification only. Effective internet access depends
on controls beyond this scan, including account-level Block Public Access,
ACLs, and other access controls. The detector uses the supplied classification
without evaluating IAM policy documents. S3-003 is a project-specific
data-protection check. The S3 fixtures model general-purpose buckets.

## IAM policies

| Policy | Severity | Condition |
| --- | --- | --- |
| IAM-001 | HIGH | A supplied policy document has an unconditional `Allow` statement with literal `"*"` in both `Action` and `Resource`. |
| IAM-002 | HIGH | A synthetic activity event explicitly identifies the account root. Findings include the outcome. |
| IAM-003 | HIGH | A successful IAM `AttachRolePolicy`, `AttachUserPolicy`, or `AttachGroupPolicy` event has no exact match in the trusted local allowlist. |

Use `iam-policy` for static document inspection and `iam-event` for activity
inspection. The static example produces IAM-001 findings for
`EmergencyAccess` and `LegacyDeployment`. The activity example produces two
IAM-002 findings for successful and failed root activity and one IAM-003
finding for a successful attachment to `ReleaseOperators`.

```sh
uv run --offline --locked sentinelops scan --resource-type iam-policy --input examples/iam-policies/noncompliant.json
uv run --offline --locked sentinelops scan --resource-type iam-event --input examples/events/iam/noncompliant.json --approvals examples/events/iam/approvals.json
```

A policy fixture is one object or an array of objects with a `PolicyId` and
a parsed `PolicyDocument`. An activity fixture is one event or an array of
events with `eventID`, `eventSource`, `eventName`, and `userIdentity`.
IAM event scans require a separate `--approvals` file. Scoped approvals
add `RecipientAccountId` to the principal type, principal name, and policy
ARN. An explicit empty array approves nothing. Invalid fixtures and
missing or invalid approvals exit with code `2`.
[Approval schemas](docs/approval-schema.md)
[IAM event outcome rules](docs/architecture/overview.md#iam-policy-snapshots-and-activity-events)

IAM-001 identifies a statement pattern. Effective permissions require
additional evaluation of explicit denies, permission boundaries, service
control policies, conditions, `NotAction`, `NotResource`, and other IAM
evaluation mechanisms outside this scanner's scope. The event checks use
supplied synthetic activity and approvals.

## CloudTrail logging policies

| Policy | Severity | Condition |
| --- | --- | --- |
| LOG-001 | CRITICAL | A completed `StopLogging` operation from `cloudtrail.amazonaws.com` succeeded for a named trail. |
| LOG-002 | CRITICAL | A completed `DeleteTrail` operation from `cloudtrail.amazonaws.com` succeeded for a named trail. |

```sh
uv run --offline --locked sentinelops scan --resource-type cloudtrail-event --input examples/events/cloudtrail/compliant.json
uv run --offline --locked sentinelops scan --resource-type cloudtrail-event --input examples/events/cloudtrail/noncompliant.json
uv run --offline --locked sentinelops scan --resource-type cloudtrail-event --input examples/events/cloudtrail/failed-operation.json
uv run --offline --locked sentinelops scan --resource-type cloudtrail-event --input examples/events/cloudtrail/malformed.json
```

Supply one completed synthetic CloudTrail-style event or an array of events.
Each event needs `eventID`, `eventSource`, and `eventName`. For a successful
in-scope operation, `requestParameters.name` must contain a concrete trail
name or ARN. A valid `errorCode` or `errorMessage` marks a failed attempt and
produces no logging finding. Completed API calls without either field are
treated as successful, including when `responseElements` is `null`.
The loader validates the entire batch before evaluation, collapses equivalent
records, and rejects conflicting records with the same event ID.
The [architecture overview](docs/architecture/overview.md#cloudtrail-logging-activity)
specifies optional fields and validation rules.

The noncompliant example prints LOG-001 for `organization-audit` and LOG-002
for the ARN ending in `trail/retired-audit`, then exits with code `1`. Both
the compliant and failed-operation examples print `[]` and exit with code `0`.
The malformed example reports a missing trail target on stderr and exits with
code `2`, even though the first event is valid.

Findings show a recorded operation at the time of the event. A successful
operation does not establish the account's current logging status, whether
other trails are operating, or whether an administrator authorized the change.

## Local development

Keep raw screenshots and validation evidence in the Git-ignored
`.private-evidence/` directory. Before adding a public screenshot, review the
image and its file metadata, and sanitize personal information, credentials,
account identifiers, and machine details.

Install Python 3.12 and uv, then run the following from the repository root.
The first sync may need package index access to download dependencies. uv keeps
the virtual environment in `.venv` and its cache in `.uv-cache`.

```sh
make setup
uv run --locked sentinelops --help
uv run --locked sentinelops scan --help
uv run --locked python -m sentinelops --version
make test
uv run --offline --locked pytest --cov=sentinelops --cov-branch --cov-report=term-missing
make lint
make format-check
make evidence
```

After setup, `make evidence` runs the test suite with branch coverage, Ruff
lint and formatting checks, and the Git whitespace check offline.

See the [policy catalogue](policies/README.md), the
[architecture overview](docs/architecture/overview.md), the
[local-first decision record](docs/adr/0001-local-first-development.md), and
the [contribution guide](CONTRIBUTING.md).
