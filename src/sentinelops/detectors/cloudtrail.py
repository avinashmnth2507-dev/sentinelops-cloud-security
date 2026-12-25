"""Detect successful CloudTrail stop-logging and trail-deletion calls."""

from dataclasses import dataclass

from sentinelops.cloudtrail_events import CloudTrailEvent, TrailAction
from sentinelops.events import EventIdentity, Outcome
from sentinelops.findings import Finding, Severity

_POLICIES = {
    TrailAction.STOP_LOGGING: (
        "LOG-001",
        "CloudTrail recorded a successful StopLogging operation for the trail.",
        "Review the caller and change history, then verify the trail's current logging status and log delivery.",
    ),
    TrailAction.DELETE_TRAIL: (
        "LOG-002",
        "CloudTrail recorded a successful DeleteTrail operation for the trail.",
        "Review the caller and change history, then verify that the required audit coverage and log delivery are in place.",
    ),
}


@dataclass(frozen=True)
class TrailEvidence:
    event_id: str
    event_time: str | None
    event_source: str
    event_name: str
    trail: str
    recipient_account_id: str | None
    aws_region: str | None
    outcome: Outcome
    identity: EventIdentity


class CloudTrailDetector:
    def detect(self, resource: CloudTrailEvent) -> tuple[Finding[TrailEvidence], ...]:
        if resource.trail is None or resource.outcome is not Outcome.SUCCESS:
            return ()
        policy_id, description, recommendation = _POLICIES[
            TrailAction(resource.event_name)
        ]
        return (
            Finding(
                policy_id=policy_id,
                severity=Severity.CRITICAL,
                resource_id=resource.trail,
                description=description,
                evidence=(
                    TrailEvidence(
                        event_id=resource.event_id,
                        event_time=resource.event_time,
                        event_source=resource.event_source,
                        event_name=resource.event_name,
                        trail=resource.trail,
                        recipient_account_id=resource.recipient_account_id,
                        aws_region=resource.aws_region,
                        outcome=resource.outcome,
                        identity=resource.identity,
                    ),
                ),
                recommended_action=recommendation,
            ),
        )
