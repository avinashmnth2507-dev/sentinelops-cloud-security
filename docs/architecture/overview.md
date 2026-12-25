# Architecture overview

## Implemented local scanner

Both resource types share the UTF-8 JSON loader, the typed
`Detector[Resource, Evidence]` contract, and immutable `Finding` and
`Severity` models. The CLI loads and validates the entire fixture before
evaluation. It writes a JSON array to stdout with exit code 0 for no findings
or 1 for findings. Invalid or unavailable fixture data, unreadable input, and
usage errors produce diagnostics on stderr and exit code 2 with empty stdout.
Fixture validation rejects duplicate JSON keys. The scanner runs offline and
performs detection only. IAM and CloudTrail policies are outside its scope.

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

## Planned event intake and evaluation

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
using a file from `examples/security-groups`, or use the S3 command above.
Run `make test` for smoke, policy, validation, and CLI tests with coverage.
Run `make lint` and `make format-check` to check source files with Ruff.
