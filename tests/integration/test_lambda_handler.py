"""Exercise the local Lambda boundary and trusted configuration."""

import json
import logging
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest

from sentinelops.lambda_handler import (
    ApprovalConfigurationError,
    EventProcessingError,
    InvalidEventError,
    lambda_handler,
    process_event,
)
from sentinelops.replay import EventRouter

FIXTURES = Path(__file__).resolve().parents[2] / "examples/events/lambda"
ENV = "SENTINELOPS_APPROVALS_FILE"


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def approvals_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV, str(FIXTURES / "approvals.json"))


@pytest.mark.parametrize(
    ("name", "recipient", "policy_ids"),
    [
        ("approved-account", "111122223333", []),
        ("other-account", "444455556666", ["IAM-003"]),
        ("multiple-findings", "111122223333", ["IAM-002", "LOG-001"]),
    ],
)
def test_handler_evaluation(name: str, recipient: str, policy_ids: list[str]) -> None:
    event = fixture(name)
    result = lambda_handler(event, None)
    assert result["event"] == {
        "event_id": event["detail"]["eventID"],
        "eventbridge_id": event["id"],
        "recipient_account_id": recipient,
        "region": event["region"],
        "event_source": event["detail"]["eventSource"],
        "event_name": event["detail"]["eventName"],
    }
    assert result["status"] == "evaluated"
    assert result["outcome"] == "success"
    assert result["event_checks_evaluated"] is True
    assert result["snapshot_work"] is None
    assert [finding["policy_id"] for finding in result["findings"]] == policy_ids
    assert result == json.loads(json.dumps(result, allow_nan=False))
    assert result == lambda_handler(event, None)


def test_approval_spoofing_is_ineffective() -> None:
    event = fixture("other-account")
    claims = fixture("approvals")
    claims["ApprovedAttachments"][0]["RecipientAccountId"] = event["account"]
    event["detail"].update(claims, approvals_path="/event-chosen-file")
    assert [f["policy_id"] for f in lambda_handler(event, None)["findings"]] == [
        "IAM-003"
    ]
    event["approvals_path"] = "/event-chosen-file"
    with pytest.raises(InvalidEventError):
        lambda_handler(event, None)


@pytest.mark.parametrize("kind", ["s3", "ec2"])
def test_snapshot_work_survives_routing(kind: str) -> None:
    event = fixture("snapshot-required")
    if kind == "ec2":
        event["source"] = "aws.ec2"
        event["detail"].update(
            eventSource="ec2.amazonaws.com",
            eventName="CreateSecurityGroup",
            requestParameters={"groupName": "example"},
            responseElements={"groupId": "sg-0123456789abcdef0"},
            userIdentity={"type": "Root", "accountId": event["account"]},
        )
    result = lambda_handler(event, None)
    assert result["status"] == "snapshot_required"
    assert result["outcome"] == "success"
    assert result["event_checks_evaluated"] is (kind == "ec2")
    if kind == "s3":
        assert result["snapshot_work"] == {
            "resource_type": "s3_bucket",
            "bucket_name": "sentinelops-example-artifacts",
        }
        assert result["findings"] == []
    else:
        assert result["snapshot_work"] == {
            "resource_type": "security_group",
            "group_id": "sg-0123456789abcdef0",
            "group_name": "example",
        }
        assert result["findings"][0]["policy_id"] == "IAM-002"


@pytest.mark.parametrize("status", ["ignored", "unsupported"])
def test_other_routing_statuses(status: str) -> None:
    event = fixture("snapshot-required")
    if status == "ignored":
        event["detail"]["errorCode"] = "AccessDenied"
    else:
        event["detail"]["eventName"] = "ListBuckets"
    result = lambda_handler(event, None)
    assert result["status"] == status
    assert result["outcome"] == ("failed" if status == "ignored" else "success")
    assert result["event_checks_evaluated"] is False
    assert result["findings"] == []
    assert result["snapshot_work"] is None


def test_snapshot_target_hint_can_be_missing() -> None:
    event = fixture("snapshot-required")
    del event["detail"]["requestParameters"]
    assert lambda_handler(event, None)["snapshot_work"] == {
        "resource_type": "s3_bucket",
        "bucket_name": None,
    }


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        [],
        {},
        fixture("approved-account")["detail"],
        {"Records": [fixture("approved-account")]},
        {**fixture("approved-account"), "account": "444455556666"},
        {**fixture("approved-account"), "region": "us-west-2"},
        {**fixture("approved-account"), "source": "aws.s3"},
        {
            **fixture("approved-account"),
            "detail-type": "AWS Console Sign In via CloudTrail",
        },
    ],
)
def test_malformed_input(invalid: object) -> None:
    with pytest.raises(InvalidEventError):
        lambda_handler(invalid, None)


@pytest.mark.parametrize(
    "changes",
    [
        {"recipientAccountId": "123"},
        {"recipientAccountId": None},
        {"requestParameters": {}},
        {"eventTime": "2026-02-30T00:00:00Z"},
        {"managementEvent": False},
        {"unconsumed": {"credential": float("nan")}},
        {"unconsumed": {10: "not a JSON key"}},
        {"unconsumed": (1, 2)},
    ],
)
def test_handler_validates_before_routing(
    changes: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected_route(*args: object) -> None:
        pytest.fail("invalid input reached event routing")

    monkeypatch.setattr(EventRouter, "route", unexpected_route)
    event = fixture("approved-account")
    event["detail"].update(changes)
    with pytest.raises(InvalidEventError):
        lambda_handler(event, None)


def test_missing_recipient_is_not_inferred_and_circular_input_fails() -> None:
    event = fixture("approved-account")
    del event["detail"]["recipientAccountId"]
    with pytest.raises(InvalidEventError):
        lambda_handler(event, None)
    event["detail"]["cycle"] = event
    with pytest.raises(InvalidEventError):
        lambda_handler(event, None)


@pytest.mark.parametrize("path", [None, "", "  ", "/missing/approval/configuration"])
def test_missing_deployment_configuration(
    path: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    if path is None:
        monkeypatch.delenv(ENV)
    else:
        monkeypatch.setenv(ENV, path)
    event = fixture("approved-account")
    event["detail"].update(
        fixture("approvals"), approvals_file=str(FIXTURES / "approvals.json")
    )
    with pytest.raises(ApprovalConfigurationError, match=ENV):
        lambda_handler(event, None)


def test_handler_and_processing_reject_legacy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "legacy.json"
    path.write_text('{"ApprovedAttachments": []}', encoding="utf-8")
    monkeypatch.setenv(ENV, str(path))
    event = fixture("approved-account")
    with pytest.raises(ApprovalConfigurationError, match="account-scoped"):
        lambda_handler(event, None)
    with pytest.raises(ApprovalConfigurationError, match="Account-scoped"):
        process_event(event, frozenset())


def test_internal_errors_fail_invocation_without_leaking_details(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(*args: object) -> None:
        raise RuntimeError("sensitive-internal-debug-message")

    monkeypatch.setattr(EventRouter, "route", broken)
    context = SimpleNamespace(aws_request_id="00000000-0000-4000-8000-000000000001")
    with pytest.raises(EventProcessingError, match="processing failed") as raised:
        lambda_handler(fixture("approved-account"), context)
    assert isinstance(raised.value.__context__, RuntimeError)
    assert raised.value.__suppress_context__
    assert json.loads(caplog.records[-1].message) == {
        "request_id": context.aws_request_id,
        "status": "internal_error",
        "finding_count": None,
    }
    assert "sensitive-internal-debug-message" not in caplog.text


def test_structured_success_logs_exclude_payload_and_evidence(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="sentinelops.lambda_handler")
    context = SimpleNamespace(aws_request_id="00000000-0000-4000-8000-000000000002")
    event = fixture("other-account")
    event["detail"]["userIdentity"]["principalId"] = "private-principal-id"
    event["detail"]["requestParameters"]["credential"] = "private-secret-token"
    result = lambda_handler(event, context)
    key = (event["account"], event["region"], event["detail"]["eventID"])
    assert json.loads(caplog.records[-1].message) == {
        "request_id": context.aws_request_id,
        "status": result["status"],
        "finding_count": 1,
        "event_key_sha256": sha256(json.dumps(key).encode("ascii")).hexdigest(),
    }
    for sensitive in (
        "private-principal-id",
        "private-secret-token",
        "assumed-role",
        "ArtifactReader",
        event["account"],
        event["detail"]["eventID"],
    ):
        assert sensitive not in caplog.text


def test_configuration_and_invalid_input_logs_are_sanitized(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    event = fixture("approved-account")
    event["detail"]["credential"] = "sensitive-event-token"
    event["detail"]["requestParameters"] = "sensitive-event-token"
    with pytest.raises(InvalidEventError):
        lambda_handler(event, SimpleNamespace(aws_request_id="not-a-runtime-id"))
    secret_path = tmp_path / "sensitive-config-path.json"
    secret_path.write_text('{"secret-config-value": null}', encoding="utf-8")
    monkeypatch.setenv(ENV, str(secret_path))
    with pytest.raises(ApprovalConfigurationError) as raised:
        lambda_handler(event, None)
    assert [json.loads(record.message) for record in caplog.records] == [
        {"finding_count": None, "status": "invalid_event"},
        {"finding_count": None, "status": "configuration_error"},
    ]
    assert str(secret_path) not in str(raised.value)
