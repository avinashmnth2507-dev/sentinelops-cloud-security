"""Route normalized activity and summarize the evaluation of a local batch."""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from sentinelops.cloudtrail_events import CloudTrailEvent, TrailAction
from sentinelops.detectors.cloudtrail import CloudTrailDetector
from sentinelops.detectors.iam import IAMEventDetector
from sentinelops.event_routes import EC2_CHANGES, S3_CHANGES
from sentinelops.events import Outcome
from sentinelops.findings import Finding
from sentinelops.fixtures import load_json_fixture
from sentinelops.iam_events import ATTACHMENT_ACTIONS, Attachment, IAMEvent
from sentinelops.normalized_events import ReplayEvent, parse_event_batch

_SNAPSHOT_ROUTES = {
    "ec2.amazonaws.com": EC2_CHANGES,
    "s3.amazonaws.com": S3_CHANGES,
}


class ProcessingStatus(StrEnum):
    EVALUATED = "evaluated"
    UNSUPPORTED = "unsupported"
    SNAPSHOT_REQUIRED = "snapshot_required"
    IGNORED = "ignored"


@dataclass(frozen=True)
class EventResult:
    record: ReplayEvent
    status: ProcessingStatus
    event_checks_evaluated: bool
    findings: tuple[Finding[object], ...]


@dataclass(frozen=True)
class ReplayStatistics:
    input_events: int
    duplicates: int
    evaluated_events: int
    unsupported_events: int
    snapshot_required_events: int
    ignored_events: int
    findings: int


@dataclass(frozen=True)
class ReplayReport:
    statistics: ReplayStatistics
    events: tuple[EventResult, ...]


class EventRouter:
    def __init__(self, approvals: frozenset[Attachment]) -> None:
        self.iam = IAMEventDetector(approvals)
        self.cloudtrail = CloudTrailDetector()

    def route(self, record: ReplayEvent) -> EventResult:
        event = record.event
        source, name = event.event_source, event.event_name
        iam = event.identity.identity_type == "Root" or (
            source == "iam.amazonaws.com" and name in ATTACHMENT_ACTIONS
        )
        logging = source == "cloudtrail.amazonaws.com" and name in TrailAction
        findings: list[Finding[object]] = []
        if iam:
            findings.extend(
                self.iam.detect(
                    IAMEvent(
                        event.event_id,
                        event.event_time,
                        source,
                        name,
                        event.identity,
                        event.outcome,
                        event.error_code,
                        event.attachment,
                    )
                )
            )
        if logging:
            findings.extend(
                self.cloudtrail.detect(
                    CloudTrailEvent(
                        event.event_id,
                        event.event_time,
                        source,
                        name,
                        event.recipient_account_id,
                        event.aws_region,
                        event.identity,
                        event.outcome,
                        event.error_code,
                        event.trail,
                    )
                )
            )

        evaluated = iam or logging
        snapshot_change = name in _SNAPSHOT_ROUTES.get(source, ())
        if snapshot_change and event.outcome is Outcome.SUCCESS:
            status = ProcessingStatus.SNAPSHOT_REQUIRED
        elif evaluated:
            status = ProcessingStatus.EVALUATED
        elif snapshot_change:
            status = ProcessingStatus.IGNORED
        else:
            status = ProcessingStatus.UNSUPPORTED
        return EventResult(record, status, evaluated, tuple(findings))


def replay_events(path: Path, approvals: frozenset[Attachment]) -> ReplayReport:
    batch = parse_event_batch(load_json_fixture(path))
    router = EventRouter(approvals)
    events = tuple(router.route(event) for event in batch.events)
    return ReplayReport(
        ReplayStatistics(
            input_events=batch.input_events,
            duplicates=batch.input_events - len(events),
            evaluated_events=sum(event.event_checks_evaluated for event in events),
            unsupported_events=sum(
                event.status is ProcessingStatus.UNSUPPORTED for event in events
            ),
            snapshot_required_events=sum(
                event.status is ProcessingStatus.SNAPSHOT_REQUIRED for event in events
            ),
            ignored_events=sum(
                event.status is ProcessingStatus.IGNORED for event in events
            ),
            findings=sum(len(event.findings) for event in events),
        ),
        events,
    )
