"""Validate local CloudTrail logging activity fixtures."""

import re
from dataclasses import dataclass
from enum import StrEnum
from operator import attrgetter
from pathlib import Path

from sentinelops.events import (
    EventIdentity,
    Outcome,
    completed_call_outcome,
    optional_string,
    parse_identity,
    validate_account_id,
)
from sentinelops.fixtures import (
    FixtureError,
    expect_nonblank_string,
    expect_object,
    load_json_fixture,
    parse_unique_records,
)

_CLOUDTRAIL_SOURCE = "cloudtrail.amazonaws.com"
_EVENT_ID = re.compile(r"[A-Za-z0-9_-]+")
_EVENT_SOURCE = re.compile(r"(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+")
_EVENT_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
_REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-[0-9]+")
_ARN_PARTITION = r"aws(?:-[a-z0-9]+)*"
_TRAIL_ARN = re.compile(
    rf"arn:{_ARN_PARTITION}:cloudtrail:{_REGION.pattern}:[0-9]{{12}}:trail/(.+)"
)
_TRAIL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,126}[A-Za-z0-9]")
_IDENTITY_ARN = re.compile(
    rf"arn:{_ARN_PARTITION}:[a-z0-9-]+:[a-z0-9-]*:(?P<account>[0-9]{{12}}|):[!-~]+"
)


class TrailAction(StrEnum):
    STOP_LOGGING = "StopLogging"
    DELETE_TRAIL = "DeleteTrail"


@dataclass(frozen=True)
class CloudTrailEvent:
    event_id: str
    event_time: str | None
    event_source: str
    event_name: str
    recipient_account_id: str | None
    aws_region: str | None
    identity: EventIdentity
    outcome: Outcome
    error_code: str | None
    trail: str | None


def load_cloudtrail_events(path: Path) -> tuple[CloudTrailEvent, ...]:
    return parse_cloudtrail_events(load_json_fixture(path))


def parse_cloudtrail_events(
    raw: object, *, path: str = "$"
) -> tuple[CloudTrailEvent, ...]:
    return parse_unique_records(
        raw, _parse_event, attrgetter("event_id"), "events", path=path
    )


def _parse_event(raw: object, path: str) -> CloudTrailEvent:
    event = expect_object(raw, path)
    event_id = expect_nonblank_string(event.get("eventID"), f"{path}.eventID")
    source = expect_nonblank_string(event.get("eventSource"), f"{path}.eventSource")
    name = expect_nonblank_string(event.get("eventName"), f"{path}.eventName")
    for key, value, pattern in (
        ("eventID", event_id, _EVENT_ID),
        ("eventSource", source, _EVENT_SOURCE),
        ("eventName", name, _EVENT_NAME),
    ):
        if not pattern.fullmatch(value):
            raise FixtureError(f"{path}.{key}: invalid {key} format")

    identity_path = f"{path}.userIdentity"
    identity = parse_identity(event.get("userIdentity", {}), identity_path)
    if identity.arn is not None:
        arn = _IDENTITY_ARN.fullmatch(identity.arn)
        if arn is None or "*" in identity.arn or "?" in identity.arn:
            raise FixtureError(f"{identity_path}.arn: expected a concrete AWS ARN")
        arn_account = arn["account"]
        if arn_account and identity.account_id and arn_account != identity.account_id:
            raise FixtureError(f"{identity_path}.arn: conflicts with accountId")

    account = optional_string(event, "recipientAccountId", path)
    if account is not None:
        validate_account_id(account, f"{path}.recipientAccountId")
    region = optional_string(event, "awsRegion", path)
    if region is not None and not _REGION.fullmatch(region):
        raise FixtureError(f"{path}.awsRegion: expected an AWS Region identifier")
    outcome, error_code = completed_call_outcome(event, path)

    trail = None
    if source == _CLOUDTRAIL_SOURCE and name in TrailAction:
        trail = _parse_trail(
            event.get("requestParameters"), outcome, f"{path}.requestParameters"
        )

    return CloudTrailEvent(
        event_id=event_id,
        event_time=optional_string(event, "eventTime", path),
        event_source=source,
        event_name=name,
        recipient_account_id=account,
        aws_region=region,
        identity=identity,
        outcome=outcome,
        error_code=error_code,
        trail=trail,
    )


def _parse_trail(raw: object, outcome: Outcome, path: str) -> str | None:
    if raw is None and outcome is Outcome.FAILED:
        return None
    params = expect_object(raw, path)
    if outcome is Outcome.FAILED and "name" not in params:
        return None
    target_path = f"{path}.name"
    target = expect_nonblank_string(params.get("name"), target_path)
    arn = _TRAIL_ARN.fullmatch(target)
    name = arn[1] if arn else target
    if (
        not _TRAIL_NAME.fullmatch(name)
        or re.search(r"[._-]{2}", name)
        or re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", name)
    ):
        raise FixtureError(
            f"{target_path}: expected a concrete CloudTrail trail name or ARN"
        )
    return target
