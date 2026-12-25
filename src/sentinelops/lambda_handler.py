"""Local Lambda-compatible entry point for one EventBridge delivery."""

import json
import logging
import os
import re
from collections.abc import Callable
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from typing import TypedDict

from sentinelops.event_ledger import ProcessingStatus
from sentinelops.fixtures import FixtureError, JSONObject
from sentinelops.iam_events import ScopedAttachmentApprovals, load_attachment_approvals
from sentinelops.normalized_events import ReplayEvent, parse_eventbridge_event
from sentinelops.replay import EventResult, EventRouter

_APPROVALS_ENV = "SENTINELOPS_APPROVALS_FILE"
_LOGGER = logging.getLogger(__name__)
_REQUEST_ID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


class InvalidEventError(ValueError):
    """The input is outside the single-event contract."""


class ApprovalConfigurationError(RuntimeError):
    """The trusted account-scoped approval configuration is unavailable or invalid."""


class EventProcessingError(RuntimeError):
    """An unexpected application error prevented processing."""


class EventIdentity(TypedDict):
    event_id: str
    eventbridge_id: str
    recipient_account_id: str
    region: str
    event_source: str
    event_name: str


class ProcessingResult(TypedDict):
    event: EventIdentity
    outcome: str
    status: str
    event_checks_evaluated: bool
    findings: list[dict[str, object]]
    snapshot_work: dict[str, str | None] | None


def process_event(
    event: object,
    approvals: ScopedAttachmentApprovals,
    *,
    router_factory: Callable[[ScopedAttachmentApprovals], EventRouter] = EventRouter,
) -> ProcessingResult:
    """Validate and evaluate one delivery with explicitly supplied trusted approvals."""
    if not isinstance(approvals, ScopedAttachmentApprovals):
        raise ApprovalConfigurationError("Account-scoped IAM approvals are required")
    try:
        record = parse_eventbridge_event(event)
    except FixtureError:
        raise InvalidEventError("Invalid SentinelOps EventBridge event") from None
    return _result(record, router_factory(approvals).route(record))


def _result(record: ReplayEvent, result: EventResult) -> ProcessingResult:
    event = record.event
    snapshot_work: dict[str, str | None] | None = None
    if result.status is ProcessingStatus.SNAPSHOT_REQUIRED:
        if event.event_source == "ec2.amazonaws.com":
            snapshot_work = {
                "resource_type": "security_group",
                "group_id": event.group_id,
                "group_name": event.group_name,
            }
        else:
            snapshot_work = {
                "resource_type": "s3_bucket",
                "bucket_name": event.bucket_name,
            }

    findings = [asdict(finding) for finding in result.findings]
    for finding in findings:
        finding["evidence"] = list(finding["evidence"])
    return {
        "event": {
            "event_id": event.event_id,
            "eventbridge_id": record.envelopes[0].id,
            "recipient_account_id": event.recipient_account_id,
            "region": event.aws_region,
            "event_source": event.event_source,
            "event_name": event.event_name,
        },
        "outcome": event.outcome.value,
        "status": result.status.value,
        "event_checks_evaluated": result.event_checks_evaluated,
        "findings": findings,
        "snapshot_work": snapshot_work,
    }


def _deployment_approvals() -> ScopedAttachmentApprovals:
    path = os.environ.get(_APPROVALS_ENV)
    if not path or not path.strip():
        raise ApprovalConfigurationError(
            f"Set {_APPROVALS_ENV} to a trusted approval file"
        )
    try:
        approvals = load_attachment_approvals(Path(path), require_scoped=True)
    except FixtureError:
        raise ApprovalConfigurationError(
            f"{_APPROVALS_ENV} must reference a readable, valid account-scoped approval file"
        ) from None
    assert isinstance(approvals, ScopedAttachmentApprovals)
    return approvals


def lambda_handler(event: object, context: object) -> ProcessingResult:
    """Load deployment configuration and return a structured processing result."""
    request_id = getattr(context, "aws_request_id", None)
    log_data: JSONObject = {"finding_count": None}
    if isinstance(request_id, str) and _REQUEST_ID.fullmatch(request_id):
        log_data["request_id"] = request_id
    try:
        result = process_event(event, _deployment_approvals())
    except ApprovalConfigurationError:
        _LOGGER.error(json.dumps({**log_data, "status": "configuration_error"}))
        raise
    except InvalidEventError:
        _LOGGER.warning(json.dumps({**log_data, "status": "invalid_event"}))
        raise
    except Exception:
        _LOGGER.error(json.dumps({**log_data, "status": "internal_error"}))
        raise EventProcessingError("SentinelOps event processing failed") from None

    identity = result["event"]
    event_key = (
        identity["recipient_account_id"],
        identity["region"],
        identity["event_id"],
    )
    log_data.update(
        status=result["status"],
        finding_count=len(result["findings"]),
        event_key_sha256=sha256(json.dumps(event_key).encode("ascii")).hexdigest(),
    )
    _LOGGER.info(json.dumps(log_data))
    return result
