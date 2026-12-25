"""Validate the replay input contract and identity used for deduplication."""

import pytest

from sentinelops.fixtures import FixtureError
from sentinelops.normalized_events import parse_event_batch


@pytest.fixture
def raw() -> dict:
    return {
        "eventID": "synthetic-001",
        "eventSource": "ec2.amazonaws.com",
        "eventName": "CreateSecurityGroup",
        "eventTime": "2026-04-05T14:00:00.25+00:00",
        "eventType": "AwsApiCall",
        "awsRegion": "us-east-1",
        "recipientAccountId": "111122223333",
        "userIdentity": {
            "type": "AssumedRole",
            "accountId": "444455556666",
            "arn": "arn:aws:sts::444455556666:assumed-role/Ops/example",
        },
        "requestParameters": {"groupName": "example"},
        "responseElements": {"groupId": "sg-0123456789abcdef0"},
        "resources": [
            {
                "ARN": "arn:aws:ec2:us-east-1:111122223333:security-group/sg-0123456789abcdef0"
            },
            {"type": "AWS::EC2::VPC", "accountId": "111122223333"},
        ],
    }


@pytest.fixture
def wrapped(raw: dict) -> dict:
    return {
        "version": "0",
        "id": "envelope-001",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "account": "111122223333",
        "region": "us-east-1",
        "time": "2026-04-05T14:00:30Z",
        "resources": [
            "arn:aws:ec2:us-east-1:111122223333:security-group/sg-0123456789abcdef0"
        ],
        "detail": raw,
    }


def test_normalization_keeps_delivery_actor_recipient_and_resources_separate(
    raw: dict, wrapped: dict
) -> None:
    (event,) = parse_event_batch([raw]).events
    (delivery,) = parse_event_batch([wrapped]).events
    assert event.event == delivery.event
    assert event.envelopes == ()
    (envelope,) = delivery.envelopes
    assert envelope.id == wrapped["id"]
    assert envelope.time == wrapped["time"]
    assert envelope.resources == tuple(wrapped["resources"])
    assert event.event.event_time == raw["eventTime"]
    assert event.event.key == ("111122223333", "us-east-1", "synthetic-001")
    assert event.event.identity.account_id == "444455556666"
    assert event.event.outcome == "success"
    assert event.event.group_id == "sg-0123456789abcdef0"
    assert event.event.group_name == "example"
    assert event.event.resources[1].type == "AWS::EC2::VPC"


@pytest.mark.parametrize(
    ("field", "value", "diagnostic"),
    [
        ("version", 0, "version"),
        ("id", "", "id"),
        ("account", "123", "12-digit"),
        ("account", "444455556666", "detail.recipientAccountId"),
        ("region", "us-west-2", "detail.awsRegion"),
        ("source", "aws.s3", "detail.eventSource"),
        ("time", "2026-02-30T00:00:00Z", "RFC 3339"),
        ("detail-type", "Scheduled Event", "unsupported CloudTrail envelope"),
        ("detail-type", "AWS Console Sign In via CloudTrail", "detail.eventType"),
        ("resources", [42], r"resources\[0\]"),
        ("detail", "encoded detail", "expected an object"),
        ("userIdentity", {}, "expected EventBridge envelope fields"),
    ],
)
def test_rejects_invalid_envelopes(
    wrapped: dict, field: str, value: object, diagnostic: str
) -> None:
    with pytest.raises(FixtureError, match=diagnostic):
        parse_event_batch([{**wrapped, field: value}])


@pytest.mark.parametrize(
    ("field", "value", "diagnostic"),
    [
        ("eventTime", "2026-04-05T14:00:00", "RFC 3339"),
        ("eventTime", "2026-04-05T14:00:00+00:99", "RFC 3339"),
        ("awsRegion", "somewhere", "AWS Region identifier"),
        ("recipientAccountId", "123", "12-digit"),
        ("managementEvent", 1, "managementEvent"),
        ("eventCategory", "Data", "eventCategory"),
        ("eventType", "AwsConsoleSignIn", "conflicts with eventSource"),
        ("eventType", "NetworkActivity", "eventType"),
        ("requestParameters", [], "requestParameters"),
        ("responseElements", 0, "responseElements"),
        ("userIdentity", {"type": "Root"}, "required for Root"),
        (
            "userIdentity",
            {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:root"},
            "root ARN conflicts",
        ),
        (
            "userIdentity",
            {
                "accountId": "111122223333",
                "arn": "arn:aws:iam::444455556666:user/Example",
            },
            "conflicts with accountId",
        ),
        ("resources", [{"ARN": "malformed"}], "concrete AWS ARN"),
        (
            "resources",
            [
                {
                    "ARN": "arn:aws:iam::444455556666:role/Example",
                    "accountId": "111122223333",
                }
            ],
            "conflicts with accountId",
        ),
        ("resources", [None], "expected an object"),
    ],
)
def test_rejects_invalid_record_metadata(
    raw: dict, field: str, value: object, diagnostic: str
) -> None:
    with pytest.raises(FixtureError, match=diagnostic):
        parse_event_batch([{**raw, field: value}])


@pytest.mark.parametrize(
    "field",
    ["eventTime", "awsRegion", "recipientAccountId", "userIdentity", "eventType"],
)
def test_wrapped_record_requires_its_own_metadata(
    raw: dict, wrapped: dict, field: str
) -> None:
    del raw[field]
    with pytest.raises(FixtureError, match=field):
        parse_event_batch([wrapped])


def test_record_cannot_contain_envelope_metadata(wrapped: dict, raw: dict) -> None:
    raw["account"] = wrapped["account"]
    with pytest.raises(FixtureError, match="must remain outside"):
        parse_event_batch([wrapped])


def test_group_identifiers_cannot_conflict(raw: dict) -> None:
    raw["requestParameters"]["groupId"] = "sg-00000000000000000"
    with pytest.raises(FixtureError, match="conflicts with requestParameters.groupId"):
        parse_event_batch([raw])


def test_batch_deduplication_ignores_key_order_and_retains_distinct_deliveries(
    raw: dict, wrapped: dict
) -> None:
    reordered = dict(reversed(tuple(raw.items())))
    other_delivery = {**wrapped, "id": "envelope-002", "detail": reordered}
    entries = [other_delivery, raw, wrapped, wrapped]
    batch = parse_event_batch(entries)
    assert batch == parse_event_batch(entries[::-1])
    assert batch.input_events == 4
    (replay,) = batch.events
    assert [envelope.id for envelope in replay.envelopes] == [
        "envelope-001",
        "envelope-002",
    ]


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("requestParameters", {"groupName": "different"}),
        ("userIdentity", {"type": "AWSService"}),
        ("errorCode", "AccessDenied"),
        ("eventTime", "2026-04-05T14:00:01Z"),
    ],
)
def test_same_scoped_id_with_different_content_fails(
    raw: dict, wrapped: dict, key: str, value: object
) -> None:
    different = {**raw, key: value}
    with pytest.raises(
        FixtureError, match=r"\$\[1\].detail: conflicting CloudTrail records"
    ):
        parse_event_batch([raw, {**wrapped, "detail": different}])


def test_same_id_in_other_recipient_or_region_is_distinct(raw: dict) -> None:
    records = [
        raw,
        {**raw, "recipientAccountId": "444455556666"},
        {**raw, "awsRegion": "us-west-2"},
    ]
    batch = parse_event_batch(records[::-1])
    assert [item.event.key for item in batch.events] == sorted(
        (record["recipientAccountId"], record["awsRegion"], record["eventID"])
        for record in records
    )


def test_record_with_unrepresentable_json_number_is_rejected(raw: dict) -> None:
    with pytest.raises(FixtureError, match="cannot compare record"):
        parse_event_batch([{**raw, "extra": float("inf")}])
