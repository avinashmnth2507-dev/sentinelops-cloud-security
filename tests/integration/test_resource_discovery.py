"""Exercise optional discovery through the handler, evaluator, and replay CLI."""

import json
import logging
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sentinelops import lambda_handler as handler_module
from sentinelops.__main__ import main
from sentinelops.iam_events import load_attachment_approvals
from sentinelops.lambda_handler import lambda_handler, process_event
from sentinelops.resource_discovery import ResourceSnapshot, ResourceType
from sentinelops.snapshot_fixtures import FixtureSnapshotProvider

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"
APPROVALS = EXAMPLES / "events/lambda/approvals.json"
INVENTORY = EXAMPLES / "resource-snapshots/inventory.json"
EVALUATION_TIME = datetime(2026, 4, 5, 16, tzinfo=UTC)
SNAPSHOTS_ENV = "SENTINELOPS_SNAPSHOTS_FILE"


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def event_fixture(name: str) -> dict:
    return read(EXAMPLES / f"events/discovery/{name}.json")


@pytest.fixture
def approvals():
    return load_attachment_approvals(APPROVALS, require_scoped=True)


@pytest.fixture
def configure(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SENTINELOPS_APPROVALS_FILE", str(APPROVALS))
    monkeypatch.setenv(SNAPSHOTS_ENV, str(INVENTORY))


@pytest.mark.parametrize(
    ("name", "discovery_status", "policies", "activity_count"),
    [
        ("ec2-compliant", "evaluated_no_findings", [], 0),
        (
            "ec2-public-ingress",
            "evaluated_with_findings",
            ["NET-001", "NET-002", "NET-004"],
            0,
        ),
        ("s3-compliant", "evaluated_no_findings", [], 0),
        ("s3-findings", "evaluated_with_findings", ["S3-001", "S3-002", "S3-003"], 0),
        ("s3-missing", "missing_snapshot", [], 0),
        ("s3-stale", "stale_snapshot", [], 0),
        ("s3-other-region", "scope_mismatch", [], 0),
        ("s3-denied", "access_denied", [], 0),
        ("s3-provider-error", "provider_error", [], 0),
        (
            "root-and-ec2-findings",
            "evaluated_with_findings",
            ["IAM-002", "NET-001", "NET-003"],
            1,
        ),
    ],
)
def test_handler_discovery_examples(
    configure,
    caplog: pytest.LogCaptureFixture,
    name,
    discovery_status,
    policies,
    activity_count,
) -> None:
    caplog.set_level(logging.INFO, logger="sentinelops.lambda_handler")
    event = event_fixture(name)
    result = lambda_handler(event, None, evaluation_time=EVALUATION_TIME)
    assert result["resource_discovery"]["status"] == discovery_status
    assert (
        result["resource_discovery"]["finding_count"] == len(policies) - activity_count
    )
    assert result["outcome"] == "success"
    assert result["event_checks_evaluated"] is bool(activity_count)
    evaluated = discovery_status.startswith("evaluated")
    assert result["status"] == ("evaluated" if evaluated else "snapshot_required")
    assert (result["snapshot_work"] is None) is evaluated
    assert [finding["policy_id"] for finding in result["findings"]] == policies
    assert [finding["origin"] for finding in result["findings"]] == (
        ["activity"] * activity_count
        + ["resource_state"] * (len(policies) - activity_count)
    )
    log = json.loads(caplog.records[-1].message)
    assert log["resource_discovery_status"] == discovery_status
    assert log["finding_count"] == len(policies)
    assert log["activity_finding_count"] == activity_count
    assert log["resource_state_finding_count"] == len(policies) - activity_count
    for private in (
        str(INVENTORY),
        event["account"],
        event["detail"]["eventID"],
        "0.0.0.0",
        "sentinelops-example",
    ):
        assert private not in caplog.text


@pytest.mark.parametrize("path", [None, "", " "])
def test_unconfigured_handler_preserves_response(
    configure, monkeypatch, approvals, path
) -> None:
    if path is None:
        monkeypatch.delenv(SNAPSHOTS_ENV)
    else:
        monkeypatch.setenv(SNAPSHOTS_ENV, path)
    event = event_fixture("root-and-ec2-findings")
    event["detail"].update(snapshot_file=str(INVENTORY), snapshot=read(INVENTORY))
    result = lambda_handler(event, None, evaluation_time=EVALUATION_TIME)
    assert result == process_event(event, approvals)
    assert result["status"] == "snapshot_required"
    assert "resource_discovery" not in result
    assert [finding["policy_id"] for finding in result["findings"]] == ["IAM-002"]
    assert "origin" not in result["findings"][0]


def test_event_cannot_supply_configuration_or_inventory_path(
    configure, tmp_path: Path
) -> None:
    event = event_fixture("s3-findings")
    forged = read(INVENTORY)
    forged["snapshots"][4]["configuration"] = {
        **forged["snapshots"][3]["configuration"],
        "BucketName": forged["snapshots"][4]["resource_id"],
    }
    path = tmp_path / "attacker-chosen.json"
    path.write_text(json.dumps(forged), encoding="utf-8")
    event["detail"].update(snapshot_file=str(path), snapshot=forged)
    result = lambda_handler(event, None, evaluation_time=EVALUATION_TIME)
    assert [finding["policy_id"] for finding in result["findings"]] == [
        "S3-001",
        "S3-002",
        "S3-003",
    ]


@pytest.mark.parametrize("failed_snapshot_event", [False, True])
def test_activity_findings_survive_without_lookup(
    configure, monkeypatch, tmp_path: Path, failed_snapshot_event
) -> None:
    monkeypatch.setenv(SNAPSHOTS_ENV, str(tmp_path / "unused.json"))
    if failed_snapshot_event:
        event = event_fixture("root-and-ec2-findings")
        event["detail"]["errorCode"] = "Client.UnauthorizedOperation"
        policy_ids = ["IAM-002"]
    else:
        event = read(EXAMPLES / "events/lambda/multiple-findings.json")
        policy_ids = ["IAM-002", "LOG-001"]
    result = lambda_handler(event, None, evaluation_time=EVALUATION_TIME)
    assert result["resource_discovery"] is None
    assert result["snapshot_work"] is None
    assert [finding["policy_id"] for finding in result["findings"]] == policy_ids
    assert all(finding["origin"] == "activity" for finding in result["findings"])


def test_invalid_configured_inventory_leaves_root_finding(
    configure, monkeypatch, tmp_path
) -> None:
    path = tmp_path / "invalid.json"
    path.write_text('{"schema_version": 2, "snapshots": []}', encoding="utf-8")
    monkeypatch.setenv(SNAPSHOTS_ENV, str(path))
    result = lambda_handler(
        event_fixture("root-and-ec2-findings"), None, evaluation_time=EVALUATION_TIME
    )
    assert result["status"] == "snapshot_required"
    assert result["resource_discovery"] == {
        "status": "invalid_snapshot",
        "captured_at": None,
        "finding_count": 0,
    }
    assert [finding["policy_id"] for finding in result["findings"]] == ["IAM-002"]


@pytest.mark.parametrize(
    "parameters", [{}, {"groupId": "../snapshot.json"}, {"groupName": "remote-admin"}]
)
def test_unusable_group_target_is_not_resolved(configure, parameters) -> None:
    event = event_fixture("ec2-public-ingress")
    event["detail"]["requestParameters"] = parameters
    result = lambda_handler(event, None, evaluation_time=EVALUATION_TIME)
    assert result["status"] == "snapshot_required"
    assert result["resource_discovery"]["status"] == "unresolved_target"
    assert result["findings"] == []


def test_create_group_uses_validated_response_group_id(configure) -> None:
    event = event_fixture("ec2-public-ingress")
    request = event["detail"]["requestParameters"]
    event["detail"].update(
        eventName="CreateSecurityGroup",
        responseElements={"groupId": request["groupId"]},
        requestParameters={"groupName": "example"},
    )
    result = lambda_handler(event, None, evaluation_time=EVALUATION_TIME)
    assert result["resource_discovery"]["status"] == "evaluated_with_findings"
    assert {finding["resource_id"] for finding in result["findings"]} == {
        request["groupId"]
    }


@pytest.mark.parametrize(
    ("captured_at", "status"),
    [
        ("2026-04-05T14:08:00Z", "evaluated_no_findings"),
        ("2026-04-05T14:07:59Z", "stale_snapshot"),
        ("2026-04-06T15:00:00+23:00", "evaluated_no_findings"),
        ("2026-04-05T16:00:00.000001Z", "invalid_snapshot"),
    ],
)
def test_capture_time_against_event_and_clock(approvals, captured_at, status) -> None:
    class Provider:
        def lookup(self, key):
            snapshot = FixtureSnapshotProvider(INVENTORY).lookup(key)
            return replace(snapshot, captured_at=datetime.fromisoformat(captured_at))

    result = process_event(
        event_fixture("s3-compliant"),
        approvals,
        snapshot_provider=Provider(),
        evaluation_time=EVALUATION_TIME,
    )
    assert result["resource_discovery"]["status"] == status


@pytest.mark.parametrize(
    ("evaluation_time", "status"),
    [
        ("2026-04-06T15:00:00Z", "evaluated_no_findings"),
        ("2026-04-06T15:00:00.000001Z", "stale_snapshot"),
    ],
)
def test_freshness_threshold(approvals, evaluation_time, status) -> None:
    result = process_event(
        event_fixture("s3-compliant"),
        approvals,
        snapshot_provider=FixtureSnapshotProvider(INVENTORY),
        evaluation_time=datetime.fromisoformat(evaluation_time),
    )
    assert result["resource_discovery"]["status"] == status


def test_normal_invocation_uses_utc_clock(configure, monkeypatch) -> None:
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            assert tz is UTC
            return EVALUATION_TIME

    monkeypatch.setattr(handler_module, "datetime", Clock)
    result = lambda_handler(event_fixture("ec2-compliant"), None)
    assert result["resource_discovery"]["status"] == "evaluated_no_findings"


def test_naive_evaluation_time_is_rejected(approvals) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        process_event(
            event_fixture("s3-compliant"),
            approvals,
            snapshot_provider=FixtureSnapshotProvider(INVENTORY),
            evaluation_time=EVALUATION_TIME.replace(tzinfo=None),
        )


@pytest.mark.parametrize(
    ("defect", "status"),
    [
        ("throws", "provider_error"),
        ("wrong_resource", "invalid_snapshot"),
        ("wrong_kind", "invalid_snapshot"),
        ("wrong_account", "scope_mismatch"),
        ("wrong_region", "scope_mismatch"),
        ("wrong_config_id", "invalid_snapshot"),
        ("wrong_config_type", "invalid_snapshot"),
        ("naive_capture_time", "invalid_snapshot"),
        ("missing_provider_response", "invalid_snapshot"),
    ],
)
def test_engine_rejects_faulty_provider_responses(approvals, defect, status) -> None:
    class Provider:
        def lookup(self, key):
            if defect == "throws":
                raise RuntimeError("private provider diagnostic")
            if defect == "missing_provider_response":
                return None
            provider = FixtureSnapshotProvider(INVENTORY)
            snapshot = provider.lookup(key)
            assert isinstance(snapshot, ResourceSnapshot)
            match defect:
                case "wrong_resource":
                    return replace(
                        snapshot, key=replace(key, resource_id="another-bucket")
                    )
                case "wrong_kind":
                    return replace(
                        snapshot,
                        key=replace(key, resource_type=ResourceType.SECURITY_GROUP),
                    )
                case "wrong_account":
                    return replace(
                        snapshot, key=replace(key, account_id="444455556666")
                    )
                case "wrong_region":
                    return replace(snapshot, key=replace(key, region="us-west-2"))
                case "wrong_config_id":
                    return replace(
                        snapshot,
                        configuration=replace(
                            snapshot.configuration, resource_id="another-bucket"
                        ),
                    )
                case "wrong_config_type":
                    group = provider.lookup(
                        replace(
                            key,
                            resource_type=ResourceType.SECURITY_GROUP,
                            resource_id="sg-0123456789abcdef0",
                        )
                    )
                    return replace(snapshot, configuration=group.configuration)
                case "naive_capture_time":
                    return replace(
                        snapshot, captured_at=snapshot.captured_at.replace(tzinfo=None)
                    )

    result = process_event(
        event_fixture("s3-compliant"),
        approvals,
        snapshot_provider=Provider(),
        evaluation_time=EVALUATION_TIME,
    )
    assert result["status"] == "snapshot_required"
    assert result["resource_discovery"] == {
        "status": status,
        "captured_at": None,
        "finding_count": 0,
    }


def test_duplicate_permissions_keep_distinct_policies(approvals, tmp_path) -> None:
    inventory = read(INVENTORY)
    rules = inventory["snapshots"][1]["configuration"]["IpPermissions"]
    rules.extend(rules[:])
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(inventory), encoding="utf-8")
    result = process_event(
        event_fixture("ec2-public-ingress"),
        approvals,
        snapshot_provider=FixtureSnapshotProvider(path),
        evaluation_time=EVALUATION_TIME,
    )
    assert [finding["policy_id"] for finding in result["findings"]] == [
        "NET-001",
        "NET-002",
        "NET-004",
    ]


def test_replay_ignores_configured_provider_and_keeps_ledger_pending(
    configure, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    batch = tmp_path / "batch.json"
    batch.write_text(
        json.dumps([event_fixture("root-and-ec2-findings")]), encoding="utf-8"
    )
    args = ["replay", "--input", str(batch), "--approvals", str(APPROVALS)]
    assert main(args) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["statistics"]["snapshot_required_events"] == 1
    assert report["statistics"]["findings"] == 1

    args.extend(["--state-db", str(tmp_path / "ledger.sqlite3")])
    assert main(args) == 1
    initial = json.loads(capsys.readouterr().out)
    assert initial["statistics"]["unresolved_snapshot_required_events"] == 1
    assert initial["statistics"]["newly_emitted_findings"] == 1
    resolved = lambda_handler(
        event_fixture("root-and-ec2-findings"), None, evaluation_time=EVALUATION_TIME
    )
    assert resolved["status"] == "evaluated"
    assert main(args) == 0
    repeat = json.loads(capsys.readouterr().out)
    assert repeat["statistics"]["unresolved_snapshot_required_events"] == 1
    assert repeat["statistics"]["newly_emitted_findings"] == 0
    assert repeat["events"][0]["previously_processed"]
