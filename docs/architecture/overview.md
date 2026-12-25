# Architecture overview

SentinelOps currently provides a local Python package, a metadata CLI, and
development tooling. The AWS workflow below describes the planned design.

## Event intake and evaluation

1. AWS Config configuration item changes arrive through Amazon EventBridge.
   Rules route selected resource events to an Amazon SQS queue for buffering.
2. A detector AWS Lambda function consumes messages, validates the event
   schema, and normalizes the resource identity and observed configuration.
   Versioned policies evaluate the normalized state and produce findings.
3. Amazon DynamoDB stores findings and workflow transitions. Deduplication keys
   and conditional writes protect against repeated delivery. A dead-letter
   queue captures messages that exhaust their retries.

## Controlled remediation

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

The smoke tests cover package metadata and the CLI. Future policy evaluation
and workflow tests should use synthetic events and run without cloud credentials.
Cloud resources and Terraform configuration are outside the repository foundation.
