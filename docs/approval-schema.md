# Trusted IAM attachment approvals

Use a UTF-8 JSON file controlled by the operator or deployment. The allowlist
applies to IAM-003 for successful `AttachRolePolicy`, `AttachUserPolicy`, and
`AttachGroupPolicy` calls. IAM-002 root activity is evaluated independently.

## Account-scoped schema version 1

```json
{
  "SchemaVersion": 1,
  "ApprovedAttachments": [
    {
      "RecipientAccountId": "111122223333",
      "PrincipalType": "Role",
      "PrincipalName": "ArtifactReader",
      "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"
    }
  ]
}
```

The object has exactly the two keys shown. `SchemaVersion` must be the JSON
integer `1`. Each array entry has exactly the four fields shown.

| Field | Requirement |
| --- | --- |
| `RecipientAccountId` | String of exactly 12 ASCII digits. |
| `PrincipalType` | `Role`, `User`, or `Group`. |
| `PrincipalName` | Exact IAM name without a path, using letters, digits, or `_+=,.@-`. |
| `PolicyArn` | Concrete AWS IAM managed policy ARN, including an AWS partition and either the `aws` owner or a 12-digit policy owner account. |

Matching is case-sensitive and requires all four values. Wildcard approval
entries, unknown fields or schema versions, wrong types, duplicate JSON
object keys, and missing required fields fail the configuration. Repeated
identical entries collapse. An empty `ApprovedAttachments` array approves
nothing.

The attachment's recipient account comes from validated CloudTrail
`recipientAccountId`. For an EventBridge delivery, the envelope's `account`
must agree. The caller's account, policy owner's account, and resource metadata
cannot supply a missing recipient. With scoped approvals, standalone IAM and
inventory scans require this field on each successful attachment. Replay and
the Lambda-compatible handler require the recipient as part of every event's
identity. Claims or paths supplied in events have no authority over approvals.

The [approved delivery](../examples/events/lambda/approved-account.json) uses
a caller from `444455556666` and recipient `111122223333`. The
[other delivery](../examples/events/lambda/other-account.json) uses caller
`111122223333` and recipient `444455556666`, with the same role name and
AWS-managed policy. Only the first matches the example configuration.

## Legacy offline CLI format

The previous object has the sole key `ApprovedAttachments`; each entry has
only `PrincipalType`, `PrincipalName`, and `PolicyArn`. Both scan and replay
still read this format. Legacy matches are unscoped and can approve
identically named principals in different accounts. Even a customer-managed
ARN identifies the policy owner and supplies no independent recipient
constraint. Use legacy approval files only with offline inputs whose account
scope is known and appropriate. The Lambda-compatible handler requires
schema version 1.

The file represents approvals at evaluation time. It has no expiry, caller
constraint, or historical approval state. To move persistent replay to scoped
approvals, use a separate SQLite path. Legacy ledgers remain compatible with
the same effective legacy allowlist under the existing replay semantics.
The CLI rejects a context mismatch, including when both approval lists are
empty. Replaying into a fresh scoped ledger can emit findings suppressed by
earlier evaluation and can emit findings again for previously seen events.
