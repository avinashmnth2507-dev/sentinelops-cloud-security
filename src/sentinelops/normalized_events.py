"""Validate replay records and keep CloudTrail and EventBridge metadata separate."""

import json
import re
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from math import isfinite

from sentinelops.cloudtrail_events import parse_cloudtrail_event
from sentinelops.event_routes import EC2_CHANGES, S3_CHANGES
from sentinelops.events import (
    EventIdentity,
    Outcome,
    optional_string,
    validate_account_id,
    validate_concrete_arn,
)
from sentinelops.fixtures import (
    FixtureError,
    JSONObject,
    expect_array,
    expect_nonblank_string,
    expect_object,
)
from sentinelops.iam_events import Attachment, parse_iam_event

type EventKey = tuple[str, str, str]

_ENVELOPE_FIELDS = frozenset(
    {"version", "id", "source", "detail-type", "account", "time", "region", "detail"}
)
_DETAIL_TYPES = {
    "AWS API Call via CloudTrail": "AwsApiCall",
    "AWS Console Sign In via CloudTrail": "AwsConsoleSignIn",
}
_EVENT_TYPES = frozenset(
    {*_DETAIL_TYPES.values(), "AwsConsoleAction", "AwsServiceEvent"}
)
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


@dataclass(frozen=True, order=True)
class EventBridgeMetadata:
    id: str
    source: str
    detail_type: str
    account: str
    region: str
    time: str
    resources: tuple[str, ...]


@dataclass(frozen=True)
class EventResource:
    arn: str | None
    account_id: str | None
    type: str | None


@dataclass(frozen=True)
class NormalizedEvent:
    event_id: str
    event_source: str
    event_name: str
    event_time: str
    aws_region: str
    recipient_account_id: str
    identity: EventIdentity
    outcome: Outcome
    error_code: str | None
    event_type: str | None
    resources: tuple[EventResource, ...]
    attachment: Attachment | None
    trail: str | None
    group_id: str | None
    group_name: str | None
    bucket_name: str | None

    @property
    def key(self) -> EventKey:
        return self.recipient_account_id, self.aws_region, self.event_id


@dataclass(frozen=True)
class ReplayEvent:
    event: NormalizedEvent
    envelopes: tuple[EventBridgeMetadata, ...]


@dataclass(frozen=True)
class ValidatedBatchEvent:
    record: ReplayEvent
    fingerprint: str


@dataclass(frozen=True)
class EventBatch:
    input_events: int
    entries: tuple[ValidatedBatchEvent, ...]

    @property
    def events(self) -> tuple[ReplayEvent, ...]:
        return tuple(entry.record for entry in self.entries)


def parse_eventbridge_event(raw: object) -> ReplayEvent:
    """Validate one decoded JSON EventBridge delivery using replay's event schema."""
    entry = expect_object(raw, "$")
    try:
        _validate_json_value(entry)
    except RecursionError as error:
        raise FixtureError("$: event nesting is too deep") from error
    record, path, envelope = _unwrap(entry, "$")
    if envelope is None:
        raise FixtureError("$: expected a single EventBridge envelope")
    event = _normalize(record, path)
    _validate_envelope(envelope, event, "$")
    return ReplayEvent(event, (envelope,))


def _validate_json_value(value: object) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise FixtureError("$: event object keys must be strings")
            _validate_json_value(child)
    elif isinstance(value, list):
        for child in value:
            _validate_json_value(child)
    elif value is None or isinstance(value, (str, bool, int)):
        return
    elif not isinstance(value, float) or not isfinite(value):
        raise FixtureError("$: event must contain only finite JSON values")


def parse_event_batch(raw: object) -> EventBatch:
    entries = expect_array(raw, "$")
    records: dict[EventKey, NormalizedEvent] = {}
    contents: dict[EventKey, str] = {}
    envelopes: dict[EventKey, set[EventBridgeMetadata]] = {}
    for index, entry in enumerate(entries):
        path = f"$[{index}]"
        record, record_path, envelope = _unwrap(expect_object(entry, path), path)
        event = _normalize(record, record_path)
        if envelope is not None:
            _validate_envelope(envelope, event, path)
            envelopes.setdefault(event.key, set()).add(envelope)
        try:
            content = json.dumps(record, sort_keys=True, allow_nan=False)
        except (ValueError, RecursionError) as error:
            raise FixtureError(
                f"{record_path}: cannot compare record: {error}"
            ) from error
        if contents.setdefault(event.key, content) != content:
            raise FixtureError(
                f"{record_path}: conflicting CloudTrail records for {event.key!r}"
            )
        records.setdefault(event.key, event)
    return EventBatch(
        len(entries),
        tuple(
            ValidatedBatchEvent(
                ReplayEvent(records[key], tuple(sorted(envelopes.get(key, ())))),
                sha256(contents[key].encode("ascii")).hexdigest(),
            )
            for key in sorted(records)
        ),
    )


def _unwrap(
    entry: JSONObject, path: str
) -> tuple[JSONObject, str, EventBridgeMetadata | None]:
    if not _ENVELOPE_FIELDS.intersection(entry):
        return entry, path, None
    if not _ENVELOPE_FIELDS <= entry.keys() or entry.keys() - _ENVELOPE_FIELDS - {
        "resources"
    }:
        raise FixtureError(
            f"{path}: expected EventBridge envelope fields and optional resources"
        )
    if entry["version"] != "0":
        raise FixtureError(f"{path}.version: expected EventBridge version '0'")
    detail_type = _required(entry, "detail-type", path)
    if detail_type not in _DETAIL_TYPES:
        raise FixtureError(f"{path}.detail-type: unsupported CloudTrail envelope type")
    resources_path = f"{path}.resources"
    resources = expect_array(entry.get("resources", []), resources_path)
    envelope = EventBridgeMetadata(
        id=_required(entry, "id", path),
        source=_required(entry, "source", path),
        detail_type=detail_type,
        account=_required(entry, "account", path),
        region=_required(entry, "region", path),
        time=_timestamp(entry, "time", path),
        resources=tuple(
            expect_nonblank_string(resource, f"{resources_path}[{index}]")
            for index, resource in enumerate(resources)
        ),
    )
    validate_account_id(envelope.account, f"{path}.account")
    return expect_object(entry["detail"], f"{path}.detail"), f"{path}.detail", envelope


def _validate_envelope(
    envelope: EventBridgeMetadata, event: NormalizedEvent, path: str
) -> None:
    service, suffix = event.event_source.split(".", 1)
    if suffix != "amazonaws.com" or envelope.source != f"aws.{service}":
        raise FixtureError(f"{path}.source: conflicts with detail.eventSource")
    if envelope.account != event.recipient_account_id:
        raise FixtureError(f"{path}.account: conflicts with detail.recipientAccountId")
    if envelope.region != event.aws_region:
        raise FixtureError(f"{path}.region: conflicts with detail.awsRegion")
    expected_type = _DETAIL_TYPES[envelope.detail_type]
    if event.event_type != expected_type:
        raise FixtureError(f"{path}.detail-type: conflicts with detail.eventType")


def _normalize(record: JSONObject, path: str) -> NormalizedEvent:
    if _ENVELOPE_FIELDS.intersection(record):
        raise FixtureError(
            f"{path}: EventBridge fields must remain outside the CloudTrail record"
        )
    _required(record, "recipientAccountId", path)
    _required(record, "awsRegion", path)
    event_time = _timestamp(record, "eventTime", path)
    trail = parse_cloudtrail_event(record, path)
    iam = parse_iam_event(record, path)
    # Required strings above have also passed the shared account and Region checks.
    assert trail.recipient_account_id is not None and trail.aws_region is not None
    if record.get("managementEvent", True) is not True:
        raise FixtureError(f"{path}.managementEvent: expected true")
    if record.get("eventCategory", "Management") != "Management":
        raise FixtureError(f"{path}.eventCategory: expected Management")
    event_type = optional_string(record, "eventType", path)
    if event_type is not None and event_type not in _EVENT_TYPES:
        raise FixtureError(f"{path}.eventType: unsupported management event type")

    identity = iam.identity
    if (
        identity.identity_type not in (None, "Root")
        and identity.arn is not None
        and re.fullmatch(r"arn:aws(?:-[a-z0-9]+)*:iam::[0-9]{12}:root", identity.arn)
    ):
        raise FixtureError(
            f"{path}.userIdentity.arn: root ARN conflicts with identity type"
        )
    if event_type == "AwsConsoleSignIn" and iam.event_source != "signin.amazonaws.com":
        raise FixtureError(
            f"{path}.eventType: sign-in event conflicts with eventSource"
        )
    if (
        iam.event_source == "signin.amazonaws.com"
        and iam.event_name == "ConsoleLogin"
        and event_type not in (None, "AwsConsoleSignIn")
    ):
        raise FixtureError(f"{path}.eventType: conflicts with ConsoleLogin")

    request = _optional_object(record, "requestParameters", path)
    response = _optional_object(record, "responseElements", path)
    group_id = group_name = bucket_name = None
    if iam.event_source == "ec2.amazonaws.com" and iam.event_name in EC2_CHANGES:
        group_id = optional_string(request, "groupId", f"{path}.requestParameters")
        response_id = optional_string(response, "groupId", f"{path}.responseElements")
        if group_id is not None and response_id is not None and group_id != response_id:
            raise FixtureError(
                f"{path}.responseElements.groupId: conflicts with requestParameters.groupId"
            )
        group_id = group_id or response_id
        group_name = optional_string(request, "groupName", f"{path}.requestParameters")
    if iam.event_source == "s3.amazonaws.com" and iam.event_name in S3_CHANGES:
        bucket_name = optional_string(
            request, "bucketName", f"{path}.requestParameters"
        )

    return NormalizedEvent(
        event_id=iam.event_id,
        event_source=iam.event_source,
        event_name=iam.event_name,
        event_time=event_time,
        aws_region=trail.aws_region,
        recipient_account_id=trail.recipient_account_id,
        identity=iam.identity,
        outcome=iam.outcome,
        error_code=iam.error_code,
        event_type=event_type,
        resources=tuple(
            _resource(resource, f"{path}.resources[{index}]")
            for index, resource in enumerate(
                expect_array(record.get("resources", []), f"{path}.resources")
            )
        ),
        attachment=iam.attachment,
        trail=trail.trail,
        group_id=group_id,
        group_name=group_name,
        bucket_name=bucket_name,
    )


def _resource(raw: object, path: str) -> EventResource:
    resource = expect_object(raw, path)
    account = optional_string(resource, "accountId", path)
    if account is not None:
        validate_account_id(account, f"{path}.accountId")
    arn = optional_string(resource, "ARN", path)
    if arn is not None:
        validate_concrete_arn(arn, account, f"{path}.ARN")
    return EventResource(arn, account, optional_string(resource, "type", path))


def _required(record: JSONObject, key: str, path: str) -> str:
    return expect_nonblank_string(record.get(key), f"{path}.{key}")


def _optional_object(record: JSONObject, key: str, path: str) -> JSONObject:
    value = record.get(key)
    return {} if value is None else expect_object(value, f"{path}.{key}")


def _timestamp(record: JSONObject, key: str, path: str) -> str:
    value = _required(record, key, path)
    try:
        if not _TIMESTAMP.fullmatch(value):
            raise ValueError
        datetime.fromisoformat(value)
    except ValueError as error:
        raise FixtureError(f"{path}.{key}: expected an RFC 3339 timestamp") from error
    return value
