"""Exercise local replay through the same CLI used by operators."""

import json
from pathlib import Path

import pytest

from sentinelops.__main__ import main
from sentinelops.replay import EventRouter, replay_events

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "events"
APPROVALS = EXAMPLES / "iam" / "approvals.json"
REPLAY = EXAMPLES / "replay"


def _run(path: Path, approvals: Path = APPROVALS) -> int:
    return main(["replay", "--input", str(path), "--approvals", str(approvals)])


def _findings(event: dict) -> list[str]:
    return [finding["policy_id"] for finding in event["findings"]]


def test_mixed_replay_has_all_root_and_operation_findings(
    capsys: pytest.CaptureFixture,
) -> None:
    assert _run(REPLAY / "mixed.json") == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["statistics"] == {
        "input_events": 12,
        "duplicates": 1,
        "evaluated_events": 8,
        "unsupported_events": 1,
        "snapshot_required_events": 2,
        "ignored_events": 1,
        "findings": 8,
    }
    events = report["events"]
    assert [_findings(event) for event in events] == [
        ["IAM-002", "IAM-003"],
        ["IAM-002", "LOG-001"],
        ["LOG-002"],
        [],
        [],
        ["IAM-002"],
        ["IAM-002"],
        [],
        [],
        [],
        ["IAM-002"],
    ]
    assert [event["status"] for event in events] == [
        "evaluated",
        "evaluated",
        "evaluated",
        "evaluated",
        "evaluated",
        "evaluated",
        "snapshot_required",
        "snapshot_required",
        "unsupported",
        "ignored",
        "evaluated",
    ]
    assert len(events[1]["record"]["envelopes"]) == 1
    assert events[2]["record"]["event"]["identity"]["account_id"] == "444455556666"
    assert events[6]["event_checks_evaluated"] is True
    assert events[7]["event_checks_evaluated"] is False
    assert (
        events[7]["record"]["event"]["bucket_name"] == "sentinelops-example-artifacts"
    )
    assert events[10]["findings"][0]["evidence"][0]["outcome"] == "failed"


def test_zero_findings_keeps_snapshot_and_unsupported_outcomes(
    capsys: pytest.CaptureFixture,
) -> None:
    assert _run(REPLAY / "no-findings.json") == 0
    stats = json.loads(capsys.readouterr().out)["statistics"]
    assert stats == {
        "input_events": 5,
        "duplicates": 0,
        "evaluated_events": 2,
        "unsupported_events": 1,
        "snapshot_required_events": 1,
        "ignored_events": 1,
        "findings": 0,
    }


def test_reordering_preserves_identical_json(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    original = REPLAY / "mixed.json"
    reordered = tmp_path / "reordered.json"
    events = json.loads(original.read_text(encoding="utf-8"))
    reordered.write_text(json.dumps(events[::-1], sort_keys=True), encoding="utf-8")
    assert _run(original) == 1
    first = capsys.readouterr()
    assert _run(reordered) == 1
    assert first == capsys.readouterr()


def test_empty_approval_file_approves_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    approvals = tmp_path / "approvals.json"
    approvals.write_text('{"ApprovedAttachments": []}', encoding="utf-8")
    assert _run(REPLAY / "no-findings.json", approvals) == 1
    events = json.loads(capsys.readouterr().out)["events"]
    assert [_findings(event) for event in events] == [[], ["IAM-003"], [], [], []]


def test_malformed_batch_never_routes_first_valid_record(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    def unexpected_route(*args: object) -> None:
        pytest.fail("event routed before batch validation")

    monkeypatch.setattr(EventRouter, "route", unexpected_route)
    assert _run(REPLAY / "malformed.json") == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "$[1].account: conflicts with detail.recipientAccountId" in captured.err


@pytest.mark.parametrize(
    "content", ['{"Records": []}', '[{"eventID": "a", "eventID": "b"}]', "[null]", "["]
)
def test_invalid_json_batch_emits_no_report(
    tmp_path: Path, capsys: pytest.CaptureFixture, content: str
) -> None:
    path = tmp_path / "input.json"
    path.write_text(content, encoding="utf-8")
    assert _run(path) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert str(path) in captured.err


def test_empty_batch_still_requires_valid_approval_configuration(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    path = tmp_path / "empty.json"
    path.write_text("[]", encoding="utf-8")
    assert replay_events(path, frozenset()).events == ()
    assert _run(path, EXAMPLES / "iam" / "malformed-approvals.json") == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "approval configuration" in captured.err
    with pytest.raises(SystemExit, match="2"):
        main(["replay", "--input", str(path)])
    assert "--approvals" in capsys.readouterr().err


def test_root_arn_without_root_type_does_not_route(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    path = tmp_path / "identity.json"
    items = json.loads((REPLAY / "no-findings.json").read_text(encoding="utf-8"))
    read = next(item for item in items if item["eventName"] == "ListKeys")
    read["userIdentity"] = {"arn": "arn:aws:iam::111122223333:root"}
    path.write_text(json.dumps([read]), encoding="utf-8")
    assert _run(path) == 0
    (event,) = json.loads(capsys.readouterr().out)["events"]
    assert event["status"] == "unsupported"
    assert event["findings"] == []


def test_root_console_login_without_result_preserves_unknown_outcome(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    source = json.loads((REPLAY / "mixed.json").read_text(encoding="utf-8"))
    login = next(
        entry["detail"] for entry in source if entry.get("source") == "aws.signin"
    )
    login["responseElements"] = None
    path = tmp_path / "login.json"
    path.write_text(json.dumps([login]), encoding="utf-8")
    assert _run(path) == 1
    (event,) = json.loads(capsys.readouterr().out)["events"]
    assert _findings(event) == ["IAM-002"]
    assert event["record"]["event"]["outcome"] == "unknown"
    assert event["findings"][0]["evidence"][0]["outcome"] == "unknown"


def test_console_login_cannot_claim_api_call_metadata(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    source = json.loads((REPLAY / "mixed.json").read_text(encoding="utf-8"))
    login = next(entry for entry in source if entry.get("source") == "aws.signin")
    login["detail-type"] = "AWS API Call via CloudTrail"
    login["detail"]["eventType"] = "AwsApiCall"
    path = tmp_path / "login.json"
    path.write_text(json.dumps([login]), encoding="utf-8")
    assert _run(path) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "$[0].detail.eventType: conflicts with ConsoleLogin" in captured.err
