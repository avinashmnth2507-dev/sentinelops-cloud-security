# Resource discovery snapshot inventory v1

Set `SENTINELOPS_SNAPSHOTS_FILE` to a trusted UTF-8 JSON file for the
Lambda-compatible handler. The handler reads this file when a successful
routed change has a usable resource identifier. The same inventory can
be selected explicitly by constructing `FixtureSnapshotProvider(Path(...))`
and passing it to `process_event(..., snapshot_provider=provider)`.
Keep the file and deployment configuration under operator control.
EventBridge and CloudTrail payloads supply lookup hints only. Their request
parameters, responses, extra metadata, and resource lists cannot supply
observed configuration or select a file. These fixtures simulate discovery
and do not establish real AWS resource state.

## Envelope and resource identity

The outer object requires integer `schema_version` equal to `1` and a
`snapshots` array, which may be empty. The reader rejects unknown fields,
duplicate JSON keys, and invalid JSON. It validates the whole inventory
before returning an entry. One malformed entry makes every lookup against
that file return `invalid_snapshot`.

| Field | Meaning |
| --- | --- |
| `account_id` | A string of 12 ASCII digits identifying the synthetic resource owner. |
| `region` | Lowercase Region identifier in the same format as the CloudTrail validator, such as `us-east-1`. |
| `resource_type` | `security_group` or `s3_bucket`. |
| `resource_id` | For EC2, `sg-` followed by 8 or 17 lowercase hexadecimal digits. For S3, a 3–63 character lowercase name using letters, digits, dots and hyphens, with alphanumeric endpoints, no consecutive dots and no dotted IPv4 form. This is a synthetic name grammar. |
| `captured_at` | An RFC 3339 timestamp with an explicit timezone. Required on every configuration entry. |
| `configuration` | A single detector input object. Required on every configuration entry. |

The first four fields form one exact lookup key. Duplicate keys are
invalid even if they contain identical data. A simulated failure entry
uses the same first four fields and a `failure` field set to
`access_denied` or `provider_error`. It omits `captured_at` and
`configuration`.

The lookup takes account and Region from the validated CloudTrail recipient
and `awsRegion`, which agree with the EventBridge envelope. For EC2 it
takes the normalized request or response `groupId`. Conflicting values
fail event validation. `groupName` remains a work hint. For S3 it uses
normalized request `bucketName`. The provider requires an exact match and
never falls back to another account, Region, type, or resource. The same
type and ID exclusively in other scopes yields `scope_mismatch`. No entry
for that type and ID yields `missing_snapshot`.

The synthetic S3 model assumes one partition, one owner and one home Region
per bucket name in an inventory, including entries that simulate a failure.
It assumes the recipient account is the bucket owner and the event Region
is the bucket's Region. Events that require cross-account or cross-Region
ownership resolution are outside this model. The Region is explicit even
for `us-east-1`. The fixture reader does not infer a Region from an ARN,
bucket name, endpoint, or S3 location constraint. Security group IDs may
appear in multiple distinct scopes.

## Configuration shapes

The nested object repeats the resource ID as `GroupId` or `BucketName`.
It must match `resource_id` exactly. Scope is declared just once in the
entry. Additional configuration fields, including owner, ARN and Region
metadata, are rejected. A configuration is a compact projection of the
fields the existing detectors consume.

- A security group requires `GroupId` and an `IpPermissions` array. Rules
  accept `IpProtocol`, `FromPort`, `ToPort`, and the existing source arrays
  `IpRanges`, `Ipv6Ranges`, `PrefixListIds` and `UserIdGroupPairs`. Each
  source object has exactly one identifier field, respectively `CidrIp`,
  `CidrIpv6`, `PrefixListId`, and either `GroupId` or `GroupName`. The
  [existing EC2 validator](architecture/overview.md#ec2-security-groups) checks
  protocols, ports, address families and required sources.
- An S3 bucket requires `BucketName`, `PolicyStatus.IsPublic`,
  `PublicAccessBlockConfiguration`, and `Versioning.Status`. All four
  Boolean block settings are required when the block configuration is an
  object. Use explicit `null` for confirmed absence of the block
  configuration. See the [existing S3 validator](architecture/overview.md#s3-bucket-snapshots).

[Example inventory](../examples/resource-snapshots/inventory.json)

## Freshness and provider contract

`ResourceSnapshotProvider.lookup(ResourceKey)` returns a validated
`ResourceSnapshot` containing that key, its capture time and a normalized
`SecurityGroup` or `S3Bucket`, or a typed `LookupFailure`. Providers are
responsible for validating the source configuration. The evaluator checks
the returned key, configuration type and ID, and capture time before
running a detector. A future provider can implement the same contract.
Unexpected exceptions from lookup map to `provider_error`. In the fixture
provider, unreadable files map to `access_denied` on permission errors
and `provider_error` on other I/O errors. A missing file therefore differs
from a valid inventory with a missing resource.

A usable capture is at or after the CloudTrail event time, at or before
evaluation time, and at most **24 hours** old at evaluation, inclusive.
A pre-event capture or an older capture is `stale_snapshot`. A
future-dated capture is `invalid_snapshot`. Comparisons use the instants
represented by the timestamps. Invocation time defaults to the UTC
clock. Tests and the local harness can supply a fixed timezone-aware
evaluation time. Even a fresh capture taken after an event only models
the state observed at its capture time. It cannot prove historical state,
link the change causally to the findings, or prove a deleted resource is
gone. Unavailable and invalid state stays pending.

[Handler response and local commands](cli.md#mocked-resource-discovery)
