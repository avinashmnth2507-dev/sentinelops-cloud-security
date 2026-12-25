"""Verify scoped approvals across local entry points and ledger contexts."""

import json
import sqlite3
from contextlib import closing
from hashlib import sha256
from pathlib import Path

import pytest

from sentinelops.__main__ import main
from sentinelops.detectors.iam import IAMEventDetector
from sentinelops.fixtures import FixtureError
from sentinelops.iam_events import (
    Attachment,
    PrincipalType,
    ScopedAttachmentApprovals,
    load_attachment_approvals,
    parse_iam_event,
)
from sentinelops.lambda_handler import process_event
from sentinelops.replay import EventRouter

FIXTURES = Path(__file__).resolve().parents[2] / "examples/events/lambda"
APPROVALS = FIXTURES / "approvals.json"
ACCOUNT = "111122223333"
OTHER_ACCOUNT = "444455556666"
ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"


def read(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def write(path: Path, value: object) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "change",
    [
        {"RecipientAccountId": "*"},
        {"RecipientAccountId": "１２３４５６７８９０１２"},
        {"RecipientAccountId": 111122223333},
        {"RecipientAccountId": "11112222333"},
        {"PrincipalType": "role"},
        {"PrincipalType": None},
        {"PrincipalName": "*"},
        {"PolicyArn": "arn:aws:iam::aws:policy/team?/ReadOnlyAccess"},
        {"PolicyArn": "arn:aws:iam::aws:policy/team*/ReadOnlyAccess"},
        {"PolicyArn": "arn:aws:s3:::policy/ReadOnlyAccess"},
        {"OtherField": "value"},
    ],
)
def test_rejects_invalid_scoped_entry(tmp_path: Path, change: dict) -> None:
    raw = read("approvals")
    raw["ApprovedAttachments"][0].update(change)
    with pytest.raises(FixtureError):
        load_attachment_approvals(write(tmp_path / "bad.json", raw))


@pytest.mark.parametrize(
    "missing", ["RecipientAccountId", "PrincipalType", "PrincipalName", "PolicyArn"]
)
def test_rejects_incomplete_scoped_entry(tmp_path: Path, missing: str) -> None:
    raw = read("approvals")
    del raw["ApprovedAttachments"][0][missing]
    with pytest.raises(FixtureError):
        load_attachment_approvals(write(tmp_path / "bad.json", raw))


@pytest.mark.parametrize(
    "raw",
    [
        {"SchemaVersion": 1},
        {"SchemaVersion": 1, "ApprovedAttachments": [], "unknown": []},
        {"SchemaVersion": 1, "ApprovedAttachments": {}},
        {"SchemaVersion": 1, "ApprovedAttachments": ["entry"]},
        {"SchemaVersion": 2, "ApprovedAttachments": []},
        {"SchemaVersion": True, "ApprovedAttachments": []},
        {"SchemaVersion": "1", "ApprovedAttachments": []},
        {"SchemaVersion": 1.0, "ApprovedAttachments": []},
    ],
)
def test_rejects_malformed_scoped_configuration(tmp_path: Path, raw: dict) -> None:
    with pytest.raises(FixtureError):
        load_attachment_approvals(write(tmp_path / "bad.json", raw))


@pytest.mark.parametrize(
    "change",
    [
        {"PrincipalType": "User"},
        {"PrincipalName": "artifactreader"},
        {"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
    ],
)
def test_scoped_approval_matches_all_attachment_fields(
    tmp_path: Path, change: dict
) -> None:
    raw = read("approvals")
    raw["ApprovedAttachments"][0].update(change)
    approvals = load_attachment_approvals(write(tmp_path / "approvals.json", raw))
    assert isinstance(approvals, ScopedAttachmentApprovals)
    assert [
        f["policy_id"]
        for f in process_event(read("approved-account"), approvals)["findings"]
    ] == ["IAM-003"]


def test_injected_processing_reuses_router_and_no_recipient_means_no_match() -> None:
    approvals = load_attachment_approvals(APPROVALS)
    assert approvals == ScopedAttachmentApprovals(
        frozenset({(ACCOUNT, Attachment(PrincipalType.ROLE, "ArtifactReader", ARN))})
    )
    event = read("other-account")
    activity = parse_iam_event(event["detail"], "$")
    assert activity.recipient_account_id is None
    assert IAMEventDetector(approvals).detect(activity)[0].policy_id == "IAM-003"

    seen = []

    def factory(config: ScopedAttachmentApprovals) -> EventRouter:
        seen.append(config)
        return EventRouter(config)

    assert (
        process_event(event, approvals, router_factory=factory)["status"] == "evaluated"
    )
    assert seen == [approvals]


@pytest.mark.parametrize("mode", ["iam-event", "inventory"])
def test_scoped_and_legacy_scan_modes(
    tmp_path: Path, capsys: pytest.CaptureFixture, mode: str
) -> None:
    events = [read("approved-account")["detail"], read("other-account")["detail"]]
    inventory = {
        "schema_version": 1,
        "security_groups": [],
        "s3_buckets": [],
        "iam_policies": [],
        "iam_events": events,
        "cloudtrail_events": [],
    }
    path = tmp_path / "scan.json"
    approval_entry = read("approvals")["ApprovedAttachments"][0]
    del approval_entry["RecipientAccountId"]
    legacy = write(tmp_path / "legacy.json", {"ApprovedAttachments": [approval_entry]})
    args = ["scan", "--input", str(path), "--resource-type", mode, "--approvals"]

    write(path, inventory if mode == "inventory" else events)
    assert main([*args, str(APPROVALS)]) == 1
    assert [f["resource_id"] for f in json.loads(capsys.readouterr().out)] == [
        events[1]["eventID"]
    ]
    assert main([*args, str(legacy)]) == 0
    assert json.loads(capsys.readouterr().out) == []

    del events[1]["recipientAccountId"]
    write(path, inventory if mode == "inventory" else events)
    assert main([*args, str(APPROVALS)]) == 2
    captured = capsys.readouterr()
    assert "recipientAccountId" in captured.err
    assert captured.out == ""
    assert main([*args, str(legacy)]) == 0


def test_persistent_context_isolates_schema_and_recipient(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    path = write(
        tmp_path / "batch.json", [read("approved-account"), read("other-account")]
    )
    db = tmp_path / "events.sqlite3"
    scoped = read("approvals")
    changed = {**scoped["ApprovedAttachments"][0], "RecipientAccountId": OTHER_ACCOUNT}
    legacy = {
        key: value for key, value in changed.items() if key != "RecipientAccountId"
    }
    original_path = write(tmp_path / "legacy.json", {"ApprovedAttachments": [legacy]})
    alternative_path = tmp_path / "alternative.json"

    def replay(config: Path) -> int:
        return main(
            [
                "replay",
                "--input",
                str(path),
                "--state-db",
                str(db),
                "--approvals",
                str(config),
            ]
        )

    assert replay(original_path) == 0
    assert (
        json.loads(capsys.readouterr().out)["statistics"]["newly_evaluated_events"] == 2
    )
    legacy_content = json.dumps([["Role", "ArtifactReader", ARN]])
    with closing(sqlite3.connect(db)) as conn:
        assert conn.execute(
            "SELECT semantics_version, approvals_fingerprint FROM evaluation_context"
        ).fetchone() == (1, sha256(legacy_content.encode("ascii")).hexdigest())
    assert replay(APPROVALS) == 2
    assert "incompatible state database evaluation context" in capsys.readouterr().err
    assert replay(original_path) == 0
    assert (
        json.loads(capsys.readouterr().out)["statistics"]["previously_processed_events"]
        == 2
    )

    db = tmp_path / "scoped.sqlite3"
    assert replay(APPROVALS) == 1
    report = json.loads(capsys.readouterr().out)
    assert [len(e["findings"]) for e in report["events"]] == [0, 1]
    assert (
        replay(
            write(
                alternative_path,
                {
                    **scoped,
                    "ApprovedAttachments": scoped["ApprovedAttachments"] * 2,
                },
            )
        )
        == 0
    )
    assert (
        json.loads(capsys.readouterr().out)["statistics"]["previously_processed_events"]
        == 2
    )
    assert (
        replay(write(alternative_path, {**scoped, "ApprovedAttachments": [changed]}))
        == 2
    )
    assert "incompatible state database evaluation context" in capsys.readouterr().err
    assert replay(original_path) == 2
    assert "incompatible state database evaluation context" in capsys.readouterr().err

    db = tmp_path / "empty.sqlite3"
    assert replay(write(original_path, {"ApprovedAttachments": []})) == 1
    capsys.readouterr()
    assert replay(write(alternative_path, {**scoped, "ApprovedAttachments": []})) == 2
    assert "incompatible state database evaluation context" in capsys.readouterr().err
