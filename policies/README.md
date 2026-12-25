# SentinelOps policy catalogue

The initial catalogue contains twelve implemented policies. Each policy
evaluates supplied local fixtures. The scanner does not consume live
CloudTrail, EventBridge, or AWS API data.

The `inventory` scan runs this same catalogue across its five required
sections. The scan modes below identify the standalone detector and the
record shape used in the corresponding inventory section. Severity,
evidence, and recommendations come from those detectors in both scan modes.
Results apply to the supplied records and time of observation.

| Policy | Severity | Scan mode | Condition |
| --- | --- | --- | --- |
| NET-001 | HIGH | `security-group` | IPv4 ingress from `0.0.0.0/0` permits TCP port 22. |
| NET-002 | HIGH | `security-group` | IPv4 ingress from `0.0.0.0/0` permits TCP port 3389. |
| NET-003 | CRITICAL | `security-group` | Ingress from `0.0.0.0/0` or `::/0` permits all IP protocols. |
| NET-004 | HIGH | `security-group` | IPv6 ingress from `::/0` permits TCP port 22 or 3389. |
| S3-001 | CRITICAL | `s3` | The supplied bucket policy status has `IsPublic` set to `true`. |
| S3-002 | HIGH | `s3` | Bucket-level Block Public Access is explicitly absent or any of its four settings is disabled. |
| S3-003 | MEDIUM | `s3` | Bucket versioning is suspended or has never been enabled. |
| IAM-001 | HIGH | `iam-policy` | A supplied policy has an unconditional `Allow` statement that explicitly lists a literal wildcard in both `Action` and `Resource`. |
| IAM-002 | HIGH | `iam-event` | An activity event explicitly identifies the account root. Evidence includes the recorded outcome. |
| IAM-003 | HIGH | `iam-event` | A successful IAM managed policy attachment to a role, user, or group lacks an exact approval tuple in the supplied trusted allowlist. |
| LOG-001 | CRITICAL | `cloudtrail-event` | A successful `StopLogging` call from `cloudtrail.amazonaws.com` targets a trail identified by name or ARN. |
| LOG-002 | CRITICAL | `cloudtrail-event` | A successful `DeleteTrail` call from `cloudtrail.amazonaws.com` targets a trail identified by name or ARN. |

NET-003 suppresses TCP findings for the same security group and address family.
The IAM attachment allowlist applies only to IAM-003.

For LOG-001 and LOG-002, an error field marks a failed attempt and produces no
logging finding. Findings identify the operation, target, event ID and
outcome, with recipient account, Region, timestamp, and validated caller
identity details when available. A successful operation does not establish
current account logging status, whether other trails are operating, or
whether an administrator authorized the operation.

For usage and fixture details, see the [CLI reference](../docs/cli.md) and
[architecture overview](../docs/architecture/overview.md).
