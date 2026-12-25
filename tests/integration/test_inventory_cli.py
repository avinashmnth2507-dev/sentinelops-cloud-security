"""Exercise the unified scanner through its CLI."""

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"
INVENTORIES = EXAMPLES / "inventory"
APPROVAL_FILE = EXAMPLES / "events" / "iam" / "approvals.json"
SECTION_MODES = (
    ("security_groups", "security-group"),
    ("s3_buckets", "s3"),
    ("iam_policies", "iam-policy"),
    ("iam_events", "iam-event"),
    ("cloudtrail_events", "cloudtrail-event"),
)
POLICIES = {
    "NET-001",
    "NET-002",
    "NET-003",
    "NET-004",
    "S3-001",
    "S3-002",
    "S3-003",
    "IAM-001",
    "IAM-002",
    "IAM-003",
    "LOG-001",
    "LOG-002",
}


def run_scan(mode: str, path: Path, *flags: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "sentinelops",
            "scan",
            "--resource-type",
            mode,
            "--input",
            str(path),
            *flags,
        ],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )


def run_inventory(path: Path, *flags: str) -> subprocess.CompletedProcess[str]:
    return run_scan("inventory", path, "--approvals", str(APPROVAL_FILE), *flags)


def write_json(path: Path, payload: object) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


@pytest.fixture
def mixed_inventory() -> dict:
    return json.loads((INVENTORIES / "noncompliant.json").read_text(encoding="utf-8"))


def test_inventory_preserves_all_detector_results(
    mixed_inventory: dict, tmp_path: Path
) -> None:
    result = run_inventory(INVENTORIES / "noncompliant.json")
    assert result.returncode == 1
    assert result.stderr == ""
    findings = json.loads(result.stdout)
    assert {finding["policy_id"] for finding in findings} == POLICIES

    expected = []
    for section, mode in SECTION_MODES:
        section_path = write_json(
            tmp_path / f"{section}.json", mixed_inventory[section]
        )
        flags = ("--approvals", str(APPROVAL_FILE)) if mode == "iam-event" else ()
        standalone = run_scan(mode, section_path, *flags)
        assert standalone.returncode == 1
        expected.extend(json.loads(standalone.stdout))
    assert findings == expected
    assert (
        run_inventory(INVENTORIES / "noncompliant.json", "--format", "json").stdout
        == result.stdout
    )


def test_inventory_order_and_duplicate_records(
    mixed_inventory: dict, tmp_path: Path
) -> None:
    original = run_inventory(INVENTORIES / "noncompliant.json")
    reordered = {"schema_version": 1}
    for section, _ in reversed(SECTION_MODES):
        entries = mixed_inventory[section]
        reordered[section] = [*reversed(entries), *entries]
    result = run_inventory(write_json(tmp_path / "reordered.json", reordered))
    assert result.returncode == 1
    assert result.stdout == original.stdout


def test_inventory_keeps_distinct_policies_and_event_occurrences(
    mixed_inventory: dict, tmp_path: Path
) -> None:
    event = {
        **mixed_inventory["iam_events"][0],
        "userIdentity": {"type": "Root", "accountId": "111122223333"},
        "ApprovedAttachments": [
            {
                "PrincipalType": "Group",
                "PrincipalName": "ReleaseOperators",
                "PolicyArn": "arn:aws:iam::aws:policy/PowerUserAccess",
            }
        ],
        "approved": True,
    }
    stop = mixed_inventory["cloudtrail_events"][1]
    mixed_inventory["iam_events"] = [event, event]
    mixed_inventory["cloudtrail_events"] = [
        stop,
        stop,
        {**stop, "eventID": "another-stop"},
    ]
    result = run_inventory(write_json(tmp_path / "events.json", mixed_inventory))
    findings = json.loads(result.stdout)
    assert [
        item["policy_id"]
        for item in findings
        if item["resource_id"] == event["eventID"]
    ] == [
        "IAM-002",
        "IAM-003",
    ]
    logging = [item for item in findings if item["policy_id"] == "LOG-001"]
    assert [item["evidence"][0]["event_id"] for item in logging] == [
        stop["eventID"],
        "another-stop",
    ]


@pytest.mark.parametrize("section", [section for section, _ in SECTION_MODES])
def test_invalid_record_in_any_section_is_atomic(
    section: str, mixed_inventory: dict, tmp_path: Path
) -> None:
    mixed_inventory[section].append({})
    path = write_json(tmp_path / "invalid.json", mixed_inventory)
    for output_format in ("json", "table"):
        result = run_inventory(path, "--format", output_format)
        assert result.returncode == 2
        assert result.stdout == ""
        assert f"$.{section}[" in result.stderr


@pytest.mark.parametrize(
    ("flags", "message"),
    [
        ((), "--approvals is required"),
        (("--approvals", str(INVENTORIES / "missing.json")), "approval configuration"),
        (
            ("--approvals", str(APPROVAL_FILE.with_name("malformed-approvals.json"))),
            "PolicyArn",
        ),
    ],
)
def test_inventory_requires_valid_approvals_even_when_empty(
    flags: tuple[str, ...], message: str, tmp_path: Path
) -> None:
    inventory = {"schema_version": 1, **{section: [] for section, _ in SECTION_MODES}}
    result = run_scan(
        "inventory", write_json(tmp_path / "empty.json", inventory), *flags
    )
    assert result.returncode == 2
    assert result.stdout == ""
    assert message in result.stderr


def test_inventory_accepts_empty_arrays(tmp_path: Path) -> None:
    inventory = {"schema_version": 1, **{section: [] for section, _ in SECTION_MODES}}
    approval_file = write_json(tmp_path / "approvals.json", {"ApprovedAttachments": []})
    path = write_json(tmp_path / "empty.json", inventory)
    result = run_scan(
        "inventory", path, "--approvals", str(approval_file), "--format", "table"
    )
    assert result.returncode == 0
    assert result.stderr == ""
    assert "Total findings: 0 (CRITICAL: 0, HIGH: 0, MEDIUM: 0)" in result.stdout
    result = run_scan("inventory", path, "--approvals", str(approval_file))
    assert result.returncode == 0
    assert result.stdout == "[]\n"


def test_compliant_inventory() -> None:
    result = run_inventory(INVENTORIES / "compliant.json")
    assert result.returncode == 0
    assert result.stdout == "[]\n"
    assert result.stderr == ""


def test_malformed_inventory_example() -> None:
    result = run_inventory(INVENTORIES / "malformed.json")
    assert result.returncode == 2
    assert result.stdout == ""
    assert "$.cloudtrail_events[0].requestParameters" in result.stderr


def test_conflicting_event_ids_fail_the_inventory(
    mixed_inventory: dict, tmp_path: Path
) -> None:
    original = mixed_inventory["cloudtrail_events"][0]
    mixed_inventory["cloudtrail_events"].append({**original, "errorCode": "Denied"})
    result = run_inventory(write_json(tmp_path / "conflict.json", mixed_inventory))
    assert result.returncode == 2
    assert result.stdout == ""
    assert "$.cloudtrail_events[2]: conflicting events" in result.stderr


def test_table_matches_json_findings() -> None:
    path = INVENTORIES / "noncompliant.json"
    findings = json.loads(run_inventory(path).stdout)
    result = run_inventory(path, "--format", "table")
    assert result.returncode == 1
    assert result.stderr == ""
    header, *rows, blank, summary = result.stdout.splitlines()
    assert header.split() == [
        "POLICY",
        "ID",
        "SEVERITY",
        "RESOURCE",
        "ID",
        "DESCRIPTION",
    ]
    assert blank == ""
    assert [row.split(maxsplit=3) for row in rows] == [
        [
            finding[key]
            for key in ("policy_id", "severity", "resource_id", "description")
        ]
        for finding in findings
    ]
    counts = Counter(finding["severity"] for finding in findings)
    assert summary == (
        f"Total findings: {len(findings)} (CRITICAL: {counts['CRITICAL']}, "
        f"HIGH: {counts['HIGH']}, MEDIUM: {counts['MEDIUM']})"
    )


def test_single_service_table_and_invalid_format() -> None:
    path = EXAMPLES / "s3-buckets" / "missing-configuration.json"
    table = run_scan("s3", path, "--format", "table")
    assert table.returncode == 1
    assert "S3-002" in table.stdout
    assert table.stdout.endswith(
        "Total findings: 1 (CRITICAL: 0, HIGH: 1, MEDIUM: 0)\n"
    )
    invalid = run_scan("s3", path, "--format", "yaml")
    assert invalid.returncode == 2
    assert invalid.stdout == ""
    assert "invalid choice" in invalid.stderr
