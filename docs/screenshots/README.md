# Engineering evidence

These 27 screenshots follow SentinelOps from its initial local setup through
detector development, offline replay, mocked discovery, and durable processing.
Test counts and coverage describe the run shown in each capture. The GitHub
views record an earlier state of the public repository.

AWS inventory, events, account scenarios, and resource snapshots are synthetic
fixtures. The Lambda-compatible handler, SQLite ledger, and repeatable demos
ran locally. Discovery and outbox delivery use local mocks. Live AWS deployment
remains planned.

The PNGs retain the captured text scale. Crops remove excess space, window
chrome, and screenshot commands. Opaque masks cover identifying prompts,
paths, and GitHub profile details. The copies use standard sRGB and omit source
capture metadata.

## Foundation

| Capture | What it shows |
| --- | --- |
| 01 · [Local development environment](foundation/local-development-environment.png) | The initial workstation and tool inventory, including available and unavailable optional utilities. |
| 02 · [Initial repository structure](foundation/initial-repository-structure.png) | The project scaffold with 19 directories and 27 files at the time of capture. |
| 03 · [Foundation quality checks](validation/foundation-quality-checks.png) | Python 3.12.15, the dependency lock, four passing tests, lint and formatting checks, and application version 0.1.0. |

## Detection and unified scanning

| Capture | What it shows |
| --- | --- |
| 04 · [EC2 ingress findings](detection/ec2-ingress-findings.png) | A clean security group, four unrestricted-ingress findings, and the expected missing-file error with exit code `2`. |
| 05 · [EC2 ingress quality checks](validation/ec2-ingress-quality-checks.png) | 132 passing tests and 100% reported coverage, plus passing lint, formatting, and Git checks. |
| 06 · [S3 bucket findings](detection/s3-bucket-findings.png) | A clean bucket, four findings covering public policy status, Block Public Access, and versioning, plus the expected malformed-configuration error. |
| 07 · [EC2 and S3 quality checks](validation/ec2-and-s3-quality-checks.png) | 185 passing tests and 100% reported coverage after adding S3 detection. |
| 08 · [IAM policy and activity findings](detection/iam-policy-and-activity-findings.png) | Two wildcard-permission findings and three activity findings for synthetic root activity and a policy attachment without a matching approval. |
| 09 · [IAM quality checks](validation/iam-quality-checks.png) | 304 passing tests and 100% reported coverage after adding IAM detection. |
| 10 · [CloudTrail logging findings](detection/cloudtrail-logging-findings.png) | Two critical findings for successful stop-logging and trail deletion. The failed operation case produces zero findings. |
| 11 · [All-detector quality checks](validation/all-detectors-quality-checks.png) | 371 passing tests and 100% reported coverage after adding CloudTrail detection. |
| 12 · [Unified synthetic inventory report](detection/unified-synthetic-inventory-report.png) | 15 findings across 12 policies and four security domains. The scan returns exit code `1` for findings. |
| 13 · [Unified engine quality checks](validation/unified-engine-quality-checks.png) | 412 passing tests and 100% reported coverage after unifying inventory scanning and reporting. |

## Event processing, deduplication, and discovery

| Capture | What it shows |
| --- | --- |
| 14 · [Offline synthetic event replay](event-processing/offline-synthetic-event-replay.png) | A 12-event batch with one duplicate, eight evaluated events, eight findings, two snapshot-required events, and unsupported and ignored events. |
| 15 · [Offline event processing quality checks](validation/offline-event-processing-quality-checks.png) | 468 passing tests and 100% reported coverage after adding event normalization, routing, and replay. |
| 16 · [SQLite replay deduplication](event-processing/sqlite-replay-deduplication.png) | Two CLI invocations against one ledger. The second recognizes 11 previously processed events, emits zero new findings, and leaves two snapshots pending. |
| 17 · [SQLite idempotency quality checks](validation/sqlite-idempotency-quality-checks.png) | 484 passing tests and 100% reported coverage after adding persistent replay deduplication. |
| 18 · [Local Lambda-compatible handler](event-processing/local-lambda-handler.png) | Four synthetic cases cover account-scoped approval, multiple findings, and a pending snapshot. The capture records that AWS deployment was not performed. |
| 19 · [Local handler quality checks](validation/local-lambda-handler-quality-checks.png) | 549 passing tests and 99% reported coverage, with one partial branch in the suite total. |
| 20 · [Mocked resource discovery validation](validation/mocked-resource-discovery-validation.png) | 616 passing tests and 99% reported coverage overall, including 100% for the resource discovery and snapshot modules in this run. |

## Early GitHub publication

| Capture | What it shows |
| --- | --- |
| 21 · [Public repository overview](github/public-repository-overview.png) | The GitHub Code view on `main` at 11 commits, with the repository structure and the documentation commit visible. |
| 22 · [Early commit history](github/early-commit-history.png) | The first 11 commits, covering the project foundation, detectors, replay, persisted deduplication, and mocked discovery. |
| 23 · [Early README preview](github/early-readme-preview.png) | The rendered README at that milestone, including the local implementation scope, example CLI commands, and planned AWS deployment. |

## Durable processing and recovery

These four captures show terminal summaries produced by a local reporting helper.

| Capture | What it shows |
| --- | --- |
| 24 · [Durable replay and persisted findings](reliability/durable-replay-and-persisted-findings.png) | Eleven unique events and nine persisted findings on the initial replay. Duplicate replay emits zero new findings, keeps two snapshots pending, and records an integrity check on the earlier ledger. |
| 25 · [Outbox retry and acknowledgement](reliability/outbox-retry-and-acknowledgement.png) | A scheduled retry advances from attempt one to two with the same delivery ID and finding payload. All nine mock deliveries are acknowledged. |
| 26 · [Durable processing quality checks](validation/durable-processing-quality-checks.png) | All 642 tests pass, with 100% statement coverage and 99.79% branch coverage. Lint, formatting, and Git whitespace checks also pass. |
| 27 · [Outbox lease expiry under contention](reliability/outbox-lease-expiry-under-contention.png) | Eight passing tests under controlled SQLite writer contention. The pre-lock variant fails as expected with pytest exit code `1`. The report records stale-attempt rejection, lease recovery, and retained findings. |
