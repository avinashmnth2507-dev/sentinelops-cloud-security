"""Route normalized activity and summarize the evaluation of a local batch."""

import json
from collections.abc import Callable
from dataclasses import astuple, dataclass
from hashlib import sha256
from pathlib import Path

from sentinelops.cloudtrail_events import CloudTrailEvent, TrailAction
from sentinelops.detectors.cloudtrail import CloudTrailDetector
from sentinelops.detectors.iam import IAMEventDetector
from sentinelops.event_ledger import (
    EvaluationContext,
    EventLedger,
    LedgerEntry,
    LedgerError,
    LedgerTransaction,
    ProcessingStatus,
)
from sentinelops.event_routes import EC2_CHANGES, S3_CHANGES
from sentinelops.events import Outcome
from sentinelops.findings import Finding
from sentinelops.fixtures import load_json_fixture
from sentinelops.iam_events import (
    ATTACHMENT_ACTIONS,
    SCOPED_APPROVALS_VERSION,
    AttachmentApprovals,
    IAMEvent,
    ScopedAttachmentApprovals,
)
from sentinelops.normalized_events import (
    EventBatch,
    EventKey,
    ReplayEvent,
    parse_event_batch,
)
from sentinelops.outbox import DurableEventStore

_SNAPSHOT_ROUTES = {
    "ec2.amazonaws.com": EC2_CHANGES,
    "s3.amazonaws.com": S3_CHANGES,
}


# Bump when normalization, fingerprints, routing or detector semantics change.
_EVALUATION_SEMANTICS_VERSION = 1


class ReplayEvaluationError(RuntimeError):
    """A validated event could not be evaluated."""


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


@dataclass(frozen=True)
class PersistentEventResult(EventResult):
    previously_processed: bool


@dataclass(frozen=True)
class PersistentReplayStatistics:
    input_events: int
    in_batch_duplicates: int
    previously_processed_events: int
    newly_evaluated_events: int
    new_event_checks_evaluated: int
    newly_emitted_findings: int
    unresolved_snapshot_required_events: int


@dataclass(frozen=True)
class PersistentReplayReport:
    statistics: PersistentReplayStatistics
    events: tuple[PersistentEventResult, ...]


class EventRouter:
    def __init__(self, approvals: AttachmentApprovals) -> None:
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
                        event.recipient_account_id,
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


def replay_events(path: Path, approvals: AttachmentApprovals) -> ReplayReport:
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


def replay_persistent_events(
    path: Path, approvals: AttachmentApprovals, ledger: EventLedger
) -> PersistentReplayReport:
    batch = parse_event_batch(load_json_fixture(path))
    with ledger.transaction(evaluation_context(approvals)) as transaction:
        return _process_batch(batch, approvals, transaction)


def replay_durable_events(
    path: Path, approvals: AttachmentApprovals, store: DurableEventStore
) -> PersistentReplayReport:
    if not isinstance(approvals, ScopedAttachmentApprovals):
        raise LedgerError("durable replay requires account-scoped IAM approvals")
    batch = parse_event_batch(load_json_fixture(path))
    with store.transaction(evaluation_context(approvals)) as transaction:
        return _process_batch(
            batch, approvals, transaction, transaction.record_findings
        )


def evaluation_context(approvals: AttachmentApprovals) -> EvaluationContext:
    if isinstance(approvals, ScopedAttachmentApprovals):
        approval_content = json.dumps(
            {
                "schema_version": SCOPED_APPROVALS_VERSION,
                "scope": "recipient_account",
                "attachments": sorted(
                    (account, *astuple(attachment))
                    for account, attachment in approvals.attachments
                ),
            },
            sort_keys=True,
        )
    else:
        # Preserve compatibility with existing ledgers under unchanged legacy semantics.
        approval_content = json.dumps(
            sorted(astuple(approval) for approval in approvals)
        )
    return EvaluationContext(
        _EVALUATION_SEMANTICS_VERSION,
        sha256(approval_content.encode("ascii")).hexdigest(),
    )


def _process_batch(
    batch: EventBatch,
    approvals: AttachmentApprovals,
    transaction: LedgerTransaction,
    record_findings: Callable[[EventKey, tuple[Finding[object], ...]], None]
    | None = None,
) -> PersistentReplayReport:
    router = EventRouter(approvals)
    previous: dict[EventKey, LedgerEntry] = {}
    events: list[PersistentEventResult] = []
    for entry in batch.entries:
        key = entry.record.event.key
        stored = transaction.lookup(key)
        if stored is not None:
            if stored.fingerprint != entry.fingerprint:
                raise LedgerError(f"conflicting CloudTrail record for {key!r}")
            previous[key] = stored

    for entry in batch.entries:
        record = entry.record
        key = record.event.key
        stored = previous.get(key)
        if stored is not None:
            events.append(
                PersistentEventResult(
                    record, stored.status, stored.event_checks_evaluated, (), True
                )
            )
            continue
        try:
            result = router.route(record)
        except Exception as error:
            raise ReplayEvaluationError(
                f"event evaluation failed for {key!r}"
            ) from error
        transaction.record(
            key,
            LedgerEntry(
                entry.fingerprint, result.status, result.event_checks_evaluated
            ),
        )
        if record_findings is not None:
            record_findings(key, result.findings)
        events.append(
            PersistentEventResult(
                record,
                result.status,
                result.event_checks_evaluated,
                result.findings,
                False,
            )
        )

    return PersistentReplayReport(
        PersistentReplayStatistics(
            input_events=batch.input_events,
            in_batch_duplicates=batch.input_events - len(events),
            previously_processed_events=len(previous),
            newly_evaluated_events=len(events) - len(previous),
            new_event_checks_evaluated=sum(
                event.event_checks_evaluated and not event.previously_processed
                for event in events
            ),
            newly_emitted_findings=sum(len(event.findings) for event in events),
            unresolved_snapshot_required_events=sum(
                event.status is ProcessingStatus.SNAPSHOT_REQUIRED for event in events
            ),
        ),
        tuple(events),
    )
