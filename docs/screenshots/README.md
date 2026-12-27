# Engineering evidence

These screenshots document local SentinelOps runs at several development
milestones. AWS inventory, events, account scenarios, and resource snapshots
come from synthetic fixtures. Resource discovery uses a local mock provider,
and outbox delivery uses a local mock destination.

Images retain their original text scale. Crops remove terminal chrome and
unused space. Visible masks cover local prompts or private script paths.
Source capture metadata and the display profile were removed, and PNGs use
standard sRGB. The captured findings, exit codes, and test results remain visible.

## Detection

| Screenshot | What it shows |
| --- | --- |
| [Unified synthetic inventory report](detection/unified-synthetic-inventory-report.png) | 15 findings across 12 policies and four security domains, with severity counts and scan exit code `1`. |
| [EC2 ingress findings](detection/ec2-ingress-findings.png) | A clean security group, four unrestricted-ingress findings, and the missing-file error with exit code `2`. |
| [S3 bucket findings](detection/s3-bucket-findings.png) | A clean bucket, findings for public policy status, Block Public Access, and versioning, plus a malformed-configuration error. |
| [IAM policy and activity findings](detection/iam-policy-and-activity-findings.png) | Wildcard permissions, synthetic root activity, and a managed policy attachment without a matching local approval. |
| [CloudTrail logging findings](detection/cloudtrail-logging-findings.png) | Two critical findings for successful stop-logging and trail-deletion activity. The failed operation case emits zero findings. |

## Event processing

| Screenshot | What it shows |
| --- | --- |
| [Offline synthetic event replay](event-processing/offline-synthetic-event-replay.png) | A 12-event batch with one duplicate, eight evaluated events, eight findings, two snapshot-required events, and unsupported and ignored events. |
| [SQLite replay deduplication](event-processing/sqlite-replay-deduplication.png) | Two CLI invocations against one ledger. Replay recognizes 11 previously processed events, emits zero new findings, and keeps two snapshots pending. |
| [Local Lambda-compatible handler](event-processing/local-lambda-handler.png) | Four synthetic cases exercise account-scoped approval, multiple findings, and a pending resource snapshot. |

## Reliability

These captures show terminal summaries produced by a local reporting helper.

| Screenshot | What it shows |
| --- | --- |
| [Durable replay and persisted findings](reliability/durable-replay-and-persisted-findings.png) | Eleven unique events, nine persisted findings, no new findings on duplicate replay, and an integrity check on the earlier ledger. |
| [Outbox retry and acknowledgement](reliability/outbox-retry-and-acknowledgement.png) | A retry advances from attempt one to two with the same delivery ID and finding payload. All nine deliveries are eventually acknowledged. |
| [Outbox lease expiry under contention](reliability/outbox-lease-expiry-under-contention.png) | Eight passing regression tests under controlled SQLite writer contention. The pre-lock variant fails as expected with pytest exit code `1`. The report also records stale-attempt rejection, lease recovery, and retained findings. |

## Validation

| Screenshot | What it shows |
| --- | --- |
| [Mocked resource discovery validation](validation/mocked-resource-discovery-validation.png) | A 616-test local run with coverage for the resource discovery and snapshot modules, followed by lint, format, and Git whitespace checks. |
| [Durable processing quality checks](validation/durable-processing-quality-checks.png) | A local reporting-helper summary of 642 passing tests, 100% statement coverage, 99.79% branch coverage, and passing lint, formatting, and Git whitespace checks. |
