"""Validate CloudTrail activity and its trail-level findings."""

import json
from pathlib import Path

import pytest

from sentinelops.cloudtrail_events import CloudTrailEvent, load_cloudtrail_events
from sentinelops.detectors.cloudtrail import CloudTrailDetector, TrailEvidence
from sentinelops.events import EventIdentity, Outcome
from sentinelops.findings import Severity
from sentinelops.fixtures import FixtureError

ACCOUNT = "111122223333"
ACTOR_ACCOUNT = "444455556666"
TRAIL = "organization-audit"
TRAIL_ARN = f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/{TRAIL}"
ACTOR_ARN = f"arn:aws:sts::{ACTOR_ACCOUNT}:assumed-role/AuditOperator/change"
PRINCIPAL = "AROAEXAMPLE:change"
ACTIONS = [("StopLogging", "LOG-001"), ("DeleteTrail", "LOG-002")]


def event(**fields: object) -> dict[str, object]:
    return {
        "eventID": "event-1",
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": "StopLogging",
        "requestParameters": {"name": TRAIL},
        **fields,
    }


def load(tmp_path: Path, raw: object) -> tuple[CloudTrailEvent, ...]:
    path = tmp_path / "events.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return load_cloudtrail_events(path)


@pytest.mark.parametrize(("action", "policy"), ACTIONS)
@pytest.mark.parametrize("trail", [TRAIL, TRAIL_ARN])
def test_success_evidence(action: str, policy: str, trail: str, tmp_path: Path) -> None:
    event_time = "2026-04-05T14:01:00Z"
    (record,) = load(
        tmp_path,
        event(
            eventName=action,
            eventTime=event_time,
            awsRegion="us-east-1",
            recipientAccountId=ACCOUNT,
            requestParameters={"name": trail},
            responseElements=None,
            userIdentity={
                "type": "AssumedRole",
                "accountId": ACTOR_ACCOUNT,
                "arn": ACTOR_ARN,
                "principalId": PRINCIPAL,
            },
        ),
    )
    (finding,) = CloudTrailDetector().detect(record)
    assert (finding.policy_id, finding.severity, finding.resource_id) == (
        policy,
        Severity.CRITICAL,
        trail,
    )
    assert action in finding.description
    assert finding.recommended_action
    assert finding.evidence == (
        TrailEvidence(
            event_id="event-1",
            event_time=event_time,
            event_source="cloudtrail.amazonaws.com",
            event_name=action,
            trail=trail,
            recipient_account_id=ACCOUNT,
            aws_region="us-east-1",
            outcome=Outcome.SUCCESS,
            identity=EventIdentity("AssumedRole", ACTOR_ACCOUNT, ACTOR_ARN, PRINCIPAL),
        ),
    )


def test_missing_context_stays_unknown(tmp_path: Path) -> None:
    (record,) = load(tmp_path, event())
    (finding,) = CloudTrailDetector().detect(record)
    (evidence,) = finding.evidence
    assert evidence.recipient_account_id is evidence.aws_region is None
    assert evidence.identity == EventIdentity(None, None, None, None)


@pytest.mark.parametrize("action", [action for action, _ in ACTIONS])
@pytest.mark.parametrize(
    "fields",
    [
        {"errorCode": "AccessDenied"},
        {"errorMessage": "Request denied"},
        {"errorCode": "AccessDenied", "requestParameters": None},
        {"errorCode": "AccessDenied", "requestParameters": {}},
    ],
)
def test_failed_operation(
    action: str, fields: dict[str, object], tmp_path: Path
) -> None:
    (record,) = load(tmp_path, event(eventName=action, **fields))
    assert record.outcome is Outcome.FAILED
    assert CloudTrailDetector().detect(record) == ()


@pytest.mark.parametrize(
    ("source", "action"),
    [
        ("cloudtrail.amazonaws.com", "StartLogging"),
        ("cloudtrail.amazonaws.com", "DescribeTrails"),
        ("cloudtrail.amazonaws.com", "stopLogging"),
        ("logs.amazonaws.com", "StopLogging"),
        ("s3.amazonaws.com", "DeleteTrail"),
        ("CloudTrail.amazonaws.com", "StopLogging"),
    ],
)
def test_unrelated_operation(source: str, action: str, tmp_path: Path) -> None:
    (record,) = load(
        tmp_path, event(eventSource=source, eventName=action, requestParameters=None)
    )
    assert CloudTrailDetector().detect(record) == ()


@pytest.mark.parametrize(
    ("fields", "field"),
    [
        ({"eventID": " "}, "eventID"),
        ({"eventID": "event 1"}, "eventID"),
        ({"eventSource": None}, "eventSource"),
        ({"eventSource": "https://cloudtrail.amazonaws.com"}, "eventSource"),
        ({"eventName": []}, "eventName"),
        ({"eventName": "StopLogging "}, "eventName"),
        ({"eventTime": None}, "eventTime"),
        ({"awsRegion": "invalid"}, "awsRegion"),
        ({"recipientAccountId": "123"}, "recipientAccountId"),
        ({"userIdentity": None}, "userIdentity"),
        ({"userIdentity": {"accountId": 123}}, "userIdentity.accountId"),
        ({"userIdentity": {"principalId": False}}, "userIdentity.principalId"),
        ({"userIdentity": {"arn": "arbitrary text"}}, "userIdentity.arn"),
        ({"userIdentity": {"arn": ACTOR_ARN + "*"}}, "userIdentity.arn"),
        (
            {"userIdentity": {"arn": ACTOR_ARN, "accountId": ACCOUNT}},
            "userIdentity.arn",
        ),
        ({"errorCode": None}, "errorCode"),
        ({"errorMessage": " "}, "errorMessage"),
        ({"requestParameters": None}, "requestParameters"),
        ({"requestParameters": []}, "requestParameters"),
        ({"requestParameters": {}}, "requestParameters.name"),
        ({"requestParameters": {"name": 123}}, "requestParameters.name"),
        (
            {"errorCode": "Denied", "requestParameters": {"name": None}},
            "requestParameters.name",
        ),
    ],
)
def test_invalid_fields(fields: dict[str, object], field: str, tmp_path: Path) -> None:
    with pytest.raises(FixtureError) as error:
        load(tmp_path, [event(), event(eventID="event-2") | fields])
    assert f"$[1].{field}:" in str(error.value)


@pytest.mark.parametrize(
    "trail",
    [
        "ab",
        "a" * 129,
        "-invalid-trail",
        "wildcard-*",
        "audit..trail",
        "192.0.2.20",
        TRAIL_ARN.replace(":cloudtrail:", ":logs:"),
        TRAIL_ARN.replace(":trail/", ":eventdatastore/"),
        TRAIL_ARN.replace(ACCOUNT, "123"),
        TRAIL_ARN.replace("us-east-1", ""),
        TRAIL_ARN.replace(TRAIL, "audit/nested"),
    ],
)
def test_invalid_trail_identifier(trail: str, tmp_path: Path) -> None:
    with pytest.raises(FixtureError, match="concrete CloudTrail trail name or ARN"):
        load(tmp_path, event(requestParameters={"name": trail}))


@pytest.mark.parametrize(
    "fields",
    [
        {"requestParameters": {"name": "another-trail"}},
        {"errorCode": "AccessDenied"},
        {"eventSource": "logs.amazonaws.com"},
        {"eventName": "DeleteTrail"},
        {"awsRegion": "us-west-2"},
        {"recipientAccountId": ACCOUNT},
        {"userIdentity": {"type": "IAMUser"}},
    ],
)
def test_conflicting_event_id(fields: dict[str, object], tmp_path: Path) -> None:
    with pytest.raises(
        FixtureError, match=r"\$\[1\]: conflicting events for 'event-1'"
    ):
        load(tmp_path, [event(), event(**fields)])


def test_separate_operations_on_the_same_trail_keep_their_event_ids(
    tmp_path: Path,
) -> None:
    records = load(
        tmp_path, [event(eventID="event-2", eventName="DeleteTrail"), event()]
    )
    findings = [
        finding for record in records for finding in CloudTrailDetector().detect(record)
    ]
    assert [
        (finding.policy_id, finding.resource_id, finding.evidence[0].event_id)
        for finding in findings
    ] == [("LOG-001", TRAIL, "event-1"), ("LOG-002", TRAIL, "event-2")]
