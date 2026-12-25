"""Detect wildcard policy statements, root activity and unapproved attachments."""

from dataclasses import dataclass

from sentinelops.findings import Finding, Severity
from sentinelops.iam_events import (
    Attachment,
    AttachmentApprovals,
    IAMEvent,
    Outcome,
    PrincipalType,
    ScopedAttachmentApprovals,
)
from sentinelops.iam_policies import Effect, IAMPolicy


@dataclass(frozen=True)
class WildcardEvidence:
    statement_index: int
    sid: str | None
    action: str
    resource: str


@dataclass(frozen=True)
class RootActivityEvidence:
    event_id: str
    event_name: str
    event_source: str
    identity_type: str
    account_id: str
    outcome: Outcome


@dataclass(frozen=True)
class AttachmentEvidence:
    event_id: str
    event_name: str
    principal_type: PrincipalType
    principal_name: str
    policy_arn: str
    outcome: Outcome


type EventEvidence = RootActivityEvidence | AttachmentEvidence


class IAMPolicyDetector:
    def detect(self, resource: IAMPolicy) -> tuple[Finding[WildcardEvidence], ...]:
        evidence = tuple(
            WildcardEvidence(index, statement.sid, "*", "*")
            for index, statement in enumerate(resource.statements)
            if statement.effect is Effect.ALLOW
            and statement.condition is None
            and statement.action_key == "Action"
            and statement.resource_key == "Resource"
            and "*" in statement.actions
            and "*" in statement.resources
        )
        if not evidence:
            return ()
        return (
            Finding(
                policy_id="IAM-001",
                severity=Severity.HIGH,
                resource_id=resource.policy_id,
                description="An unconditional Allow statement explicitly uses wildcard Action and Resource.",
                evidence=evidence,
                recommended_action="Review the statement and scope actions and resources to the intended access.",
            ),
        )


class IAMEventDetector:
    def __init__(self, approvals: AttachmentApprovals) -> None:
        self.approvals = approvals

    def _is_approved(self, attachment: Attachment, recipient: str | None) -> bool:
        if isinstance(self.approvals, ScopedAttachmentApprovals):
            return (
                recipient is not None
                and (recipient, attachment) in self.approvals.attachments
            )
        return attachment in self.approvals

    def detect(self, resource: IAMEvent) -> tuple[Finding[EventEvidence], ...]:
        findings: list[Finding[EventEvidence]] = []
        identity = resource.identity
        if identity.identity_type == "Root" and identity.account_id is not None:
            findings.append(
                Finding(
                    policy_id="IAM-002",
                    severity=Severity.HIGH,
                    resource_id=resource.event_id,
                    description="The event records explicitly identified root-account activity.",
                    evidence=(
                        RootActivityEvidence(
                            resource.event_id,
                            resource.event_name,
                            resource.event_source,
                            identity.identity_type,
                            identity.account_id,
                            resource.outcome,
                        ),
                    ),
                    recommended_action="Review the root activity and verify whether it was expected.",
                )
            )

        attachment = resource.attachment
        if (
            resource.outcome is Outcome.SUCCESS
            and attachment is not None
            and not self._is_approved(attachment, resource.recipient_account_id)
        ):
            findings.append(
                Finding(
                    policy_id="IAM-003",
                    severity=Severity.HIGH,
                    resource_id=resource.event_id,
                    description="A successful IAM managed policy attachment has no matching local approval.",
                    evidence=(
                        AttachmentEvidence(
                            resource.event_id,
                            resource.event_name,
                            attachment.principal_type,
                            attachment.principal_name,
                            attachment.policy_arn,
                            resource.outcome,
                        ),
                    ),
                    recommended_action="Verify the change and review the managed policy attached to the principal.",
                )
            )

        return tuple(findings)
