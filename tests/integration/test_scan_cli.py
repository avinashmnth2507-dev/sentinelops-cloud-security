"""Run the scan entry point as a subprocess with synthetic fixtures."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parents[2] / "examples" / "security-groups"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "sentinelops", *args],
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )


@pytest.mark.parametrize(
    ("name", "status", "expected"),
    [
        ("compliant.json", 0, []),
        (
            "noncompliant.json",
            1,
            [
                (
                    "sg-0123456789abcdef0",
                    "NET-001",
                    "HIGH",
                    [("0.0.0.0/0", "tcp", [22])],
                ),
                (
                    "sg-0123456789abcdef0",
                    "NET-002",
                    "HIGH",
                    [("0.0.0.0/0", "tcp", [3389])],
                ),
                ("sg-0123456789abcdef0", "NET-004", "HIGH", [("::/0", "tcp", [22])]),
                (
                    "sg-0fedcba9876543210",
                    "NET-003",
                    "CRITICAL",
                    [("0.0.0.0/0", "-1", None), ("::/0", "-1", None)],
                ),
            ],
        ),
    ],
)
def test_scan_example_fixtures(name: str, status: int, expected: list[tuple]) -> None:
    path = FIXTURES / name
    result = run_cli("scan", "--input", str(path))
    assert result.returncode == status
    assert result.stderr == ""
    findings = json.loads(result.stdout)
    actual = []
    for finding in findings:
        assert set(finding) == {
            "policy_id",
            "severity",
            "resource_id",
            "description",
            "evidence",
            "recommended_action",
        }
        assert finding["description"]
        assert finding["recommended_action"]
        actual.append(
            (
                finding["resource_id"],
                finding["policy_id"],
                finding["severity"],
                [
                    (item["cidr"], item["protocol"], item["ports"])
                    for item in finding["evidence"]
                ],
            )
        )
    assert actual == expected


def test_scan_output_is_byte_identical_when_input_is_reordered(tmp_path: Path) -> None:
    original = FIXTURES / "noncompliant.json"
    payload = json.loads(original.read_text(encoding="utf-8"))
    payload["SecurityGroups"].reverse()
    for group in payload["SecurityGroups"]:
        group["IpPermissions"].reverse()
        for permission in group["IpPermissions"]:
            permission.get("IpRanges", []).reverse()
    reordered = tmp_path / "reordered.json"
    reordered.write_text(json.dumps(payload), encoding="utf-8")
    first = run_cli("scan", "--input", str(original))
    second = run_cli("scan", "--input", str(reordered))
    assert first.returncode == second.returncode == 1
    assert first.stdout == second.stdout


@pytest.mark.parametrize("payload", [[], {"SecurityGroups": [], "NextToken": None}])
def test_scan_empty_inventory(payload: object, tmp_path: Path) -> None:
    path = tmp_path / "empty-inventory.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    result = run_cli("scan", "--input", str(path))
    assert (result.returncode, result.stdout, result.stderr) == (0, "[]\n", "")


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"", "invalid JSON at line 1"),
        (b"{", "invalid JSON at line 1"),
        (b"\xff", "utf-8"),
        (
            b'{"GroupId":"sg-test","IpPermissions":[],"IpPermissions":[]}',
            "duplicate JSON key",
        ),
        (b'{"SecurityGroups":[],"Extra":NaN}', "invalid JSON constant NaN"),
        (b'{"SecurityGroups":[],"Extra":' + b"9" * 5000 + b"}", "invalid JSON"),
        (b'{"GroupId":"sg-test"}', "$.IpPermissions"),
        (
            b'[{"GroupId":"sg-good","IpPermissions":[{"IpProtocol":"-1","IpRanges":'
            b'[{"CidrIp":"0.0.0.0/0"}]}]},{"GroupId":"sg-bad","IpPermissions":null}]',
            "$[1].IpPermissions",
        ),
    ],
)
def test_scan_invalid_input_reports_error_without_findings(
    content: bytes, message: str, tmp_path: Path
) -> None:
    path = tmp_path / "invalid.json"
    path.write_bytes(content)
    result = run_cli("scan", "--input", str(path))
    assert result.returncode == 2
    assert result.stdout == ""
    assert str(path) in result.stderr
    assert message in result.stderr
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize("is_directory", [False, True])
def test_scan_unreadable_path(is_directory: bool, tmp_path: Path) -> None:
    path = tmp_path if is_directory else tmp_path / "missing.json"
    result = run_cli("scan", "--input", str(path))
    assert result.returncode == 2
    assert result.stdout == ""
    assert str(path) in result.stderr


@pytest.mark.parametrize(
    ("args", "status", "stream", "message"),
    [
        (("--help",), 0, "stdout", "scan"),
        (("scan", "--help"), 0, "stdout", "--input"),
        (("scan",), 2, "stderr", "--input"),
        (("unknown",), 2, "stderr", "invalid choice"),
    ],
)
def test_scan_help_and_usage(
    args: tuple[str, ...], status: int, stream: str, message: str
) -> None:
    result = run_cli(*args)
    assert result.returncode == status
    assert message in getattr(result, stream)


S3_FIXTURES = FIXTURES.parent / "s3-buckets"


@pytest.mark.parametrize(
    ("name", "status", "expected"),
    [
        ("compliant.json", 0, []),
        (
            "noncompliant.json",
            1,
            [
                (
                    "sentinelops-example-imports",
                    "S3-003",
                    "MEDIUM",
                    [("Versioning.Status", "Unversioned")],
                ),
                (
                    "sentinelops-example-legacy-media",
                    "S3-001",
                    "CRITICAL",
                    [("PolicyStatus.IsPublic", True)],
                ),
                (
                    "sentinelops-example-legacy-media",
                    "S3-002",
                    "HIGH",
                    [
                        ("PublicAccessBlockConfiguration.IgnorePublicAcls", False),
                        ("PublicAccessBlockConfiguration.RestrictPublicBuckets", False),
                    ],
                ),
                (
                    "sentinelops-example-legacy-media",
                    "S3-003",
                    "MEDIUM",
                    [("Versioning.Status", "Suspended")],
                ),
            ],
        ),
        (
            "missing-configuration.json",
            1,
            [
                (
                    "sentinelops-example-legacy-archive",
                    "S3-002",
                    "HIGH",
                    [("PublicAccessBlockConfiguration", None)],
                ),
            ],
        ),
    ],
)
def test_scan_s3_examples(name: str, status: int, expected: list[tuple]) -> None:
    result = run_cli(
        "scan", "--resource-type", "s3", "--input", str(S3_FIXTURES / name)
    )
    assert result.returncode == status
    assert result.stderr == ""
    assert [
        (
            item["resource_id"],
            item["policy_id"],
            item["severity"],
            [(entry["field"], entry["observed"]) for entry in item["evidence"]],
        )
        for item in json.loads(result.stdout)
    ] == expected


def test_scan_s3_validates_entire_inventory(tmp_path: Path) -> None:
    path = S3_FIXTURES / "malformed.json"
    result = run_cli("scan", "--resource-type", "s3", "--input", str(path))
    assert result.returncode == 2
    assert result.stdout == ""
    assert str(path) in result.stderr
    assert "$[1].PublicAccessBlockConfiguration.RestrictPublicBuckets" in result.stderr

    payload = json.loads(path.read_text(encoding="utf-8"))
    del payload[1]["PolicyStatus"]
    unavailable = tmp_path / "unavailable.json"
    unavailable.write_text(json.dumps(payload), encoding="utf-8")
    result = run_cli("scan", "--resource-type", "s3", "--input", str(unavailable))
    assert result.returncode == 2
    assert result.stdout == ""
    assert "$[1].PolicyStatus" in result.stderr


def test_scan_s3_output_is_identical_after_reordering_and_repeating_buckets(
    tmp_path: Path,
) -> None:
    original = S3_FIXTURES / "noncompliant.json"
    payload = json.loads(original.read_text(encoding="utf-8"))
    reordered = tmp_path / "reordered.json"
    reordered.write_text(json.dumps([*reversed(payload), payload[0]]), encoding="utf-8")
    args = ("scan", "--resource-type", "s3", "--input")
    first = run_cli(*args, str(original))
    second = run_cli(*args, str(reordered))
    assert first.returncode == second.returncode == 1
    assert first.stdout == second.stdout


def test_scan_explicit_security_group_matches_default() -> None:
    path = str(FIXTURES / "noncompliant.json")
    default = run_cli("scan", "--input", path)
    explicit = run_cli("scan", "--resource-type", "security-group", "--input", path)
    assert (explicit.returncode, explicit.stdout, explicit.stderr) == (
        default.returncode,
        default.stdout,
        default.stderr,
    )


@pytest.mark.parametrize(
    ("resource_type", "path", "message"),
    [
        ("unknown", S3_FIXTURES / "compliant.json", "invalid choice"),
        ("s3", FIXTURES / "compliant.json", "$.BucketName"),
        ("security-group", S3_FIXTURES / "compliant.json", "$.GroupId"),
    ],
)
def test_scan_rejects_unknown_or_mismatched_resource_type(
    resource_type: str, path: Path, message: str
) -> None:
    result = run_cli("scan", "--resource-type", resource_type, "--input", str(path))
    assert result.returncode == 2
    assert result.stdout == ""
    assert message in result.stderr


IAM_POLICIES = FIXTURES.parent / "iam-policies"
IAM_EVENTS = FIXTURES.parent / "events" / "iam"
IAM_APPROVALS = ("--approvals", str(IAM_EVENTS / "approvals.json"))


@pytest.mark.parametrize(
    ("resource_type", "path", "flags", "expected"),
    [
        ("iam-policy", IAM_POLICIES / "compliant.json", (), []),
        (
            "iam-policy",
            IAM_POLICIES / "noncompliant.json",
            (),
            [
                ("EmergencyAccess", "IAM-001", "HIGH", [(0, None)]),
                ("LegacyDeployment", "IAM-001", "HIGH", [(1, "LegacyWildcard")]),
            ],
        ),
        ("iam-event", IAM_EVENTS / "compliant.json", IAM_APPROVALS, []),
        (
            "iam-event",
            IAM_EVENTS / "noncompliant.json",
            IAM_APPROVALS,
            [
                (
                    "22222222-2222-4222-8222-222222222221",
                    "IAM-002",
                    "HIGH",
                    ["success"],
                ),
                ("22222222-2222-4222-8222-222222222222", "IAM-002", "HIGH", ["failed"]),
                (
                    "22222222-2222-4222-8222-222222222223",
                    "IAM-003",
                    "HIGH",
                    ["success"],
                ),
            ],
        ),
    ],
)
def test_scan_iam_examples(
    resource_type: str, path: Path, flags: tuple[str, ...], expected: list[tuple]
) -> None:
    result = run_cli(
        "scan", "--resource-type", resource_type, "--input", str(path), *flags
    )
    assert result.returncode == int(bool(expected))
    assert result.stderr == ""
    findings = json.loads(result.stdout)
    assert [
        (
            item["resource_id"],
            item["policy_id"],
            item["severity"],
            [
                (entry["statement_index"], entry["sid"])
                if resource_type == "iam-policy"
                else entry["outcome"]
                for entry in item["evidence"]
            ],
        )
        for item in findings
    ] == expected


@pytest.mark.parametrize(
    ("resource_type", "path", "flags", "message"),
    [
        (
            "iam-policy",
            IAM_POLICIES / "malformed.json",
            (),
            "$[1].PolicyDocument.Statement.Action[1]",
        ),
        (
            "iam-event",
            IAM_EVENTS / "malformed.json",
            IAM_APPROVALS,
            "$[1].requestParameters.policyArn",
        ),
        ("iam-event", IAM_EVENTS / "noncompliant.json", (), "--approvals is required"),
        (
            "iam-event",
            IAM_EVENTS / "noncompliant.json",
            ("--approvals", str(IAM_EVENTS / "malformed-approvals.json")),
            "$.ApprovedAttachments[0].PolicyArn",
        ),
        (
            "iam-event",
            IAM_EVENTS / "noncompliant.json",
            ("--approvals", str(IAM_EVENTS / "missing-approvals.json")),
            "approval configuration",
        ),
        (
            "iam-policy",
            IAM_POLICIES / "noncompliant.json",
            IAM_APPROVALS,
            "only valid with",
        ),
    ],
)
def test_scan_iam_errors(
    resource_type: str, path: Path, flags: tuple[str, ...], message: str
) -> None:
    result = run_cli(
        "scan", "--resource-type", resource_type, "--input", str(path), *flags
    )
    assert result.returncode == 2
    assert result.stdout == ""
    assert message in result.stderr
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize(
    ("resource_type", "path", "flags"),
    [
        ("iam-policy", IAM_POLICIES / "noncompliant.json", ()),
        ("iam-event", IAM_EVENTS / "noncompliant.json", IAM_APPROVALS),
    ],
)
def test_scan_iam_deterministic_for_reordered_and_repeated_records(
    resource_type: str, path: Path, flags: tuple[str, ...], tmp_path: Path
) -> None:
    payload = json.loads(path.read_text(encoding="utf-8"))
    reordered = tmp_path / "reordered.json"
    reordered.write_text(json.dumps([*reversed(payload), payload[0]]), encoding="utf-8")
    args = ("scan", "--resource-type", resource_type, *flags, "--input")
    first = run_cli(*args, str(path))
    second = run_cli(*args, str(reordered))
    assert first.returncode == second.returncode == 1
    assert first.stdout == second.stdout


CLOUDTRAIL_EVENTS = FIXTURES.parent / "events" / "cloudtrail"
CLOUDTRAIL_ARGS = ("scan", "--resource-type", "cloudtrail-event", "--input")


@pytest.mark.parametrize(
    ("fixture", "status", "policies"),
    [
        ("compliant.json", 0, []),
        ("failed-operation.json", 0, []),
        ("noncompliant.json", 1, ["LOG-001", "LOG-002"]),
        ("malformed.json", 2, []),
    ],
)
def test_scan_cloudtrail_examples(
    fixture: str, status: int, policies: list[str]
) -> None:
    result = run_cli(*CLOUDTRAIL_ARGS, str(CLOUDTRAIL_EVENTS / fixture))
    assert result.returncode == status
    if status == 2:
        assert result.stdout == ""
        assert "$[1].requestParameters.name" in result.stderr
    else:
        assert result.stderr == ""
        findings = json.loads(result.stdout)
        assert [finding["policy_id"] for finding in findings] == policies
        assert all(finding["severity"] == "CRITICAL" for finding in findings)
        assert all(
            finding["evidence"][0]["outcome"] == "success" for finding in findings
        )


def test_scan_cloudtrail_reorders_and_deduplicates_events(tmp_path: Path) -> None:
    original = CLOUDTRAIL_EVENTS / "noncompliant.json"
    payload = json.loads(original.read_text(encoding="utf-8"))
    duplicate = {**payload[0], "sourceIPAddress": "192.0.2.21"}
    shuffled = tmp_path / "shuffled.json"
    shuffled.write_text(json.dumps([*reversed(payload), duplicate]), encoding="utf-8")
    first = run_cli(*CLOUDTRAIL_ARGS, str(original))
    second = run_cli(*CLOUDTRAIL_ARGS, str(shuffled))
    assert first.returncode == second.returncode == 1
    assert first.stdout == second.stdout


def test_scan_cloudtrail_conflicts_produce_no_output(tmp_path: Path) -> None:
    original = CLOUDTRAIL_EVENTS / "noncompliant.json"
    payload = json.loads(original.read_text(encoding="utf-8"))
    conflict = {**payload[0], "errorCode": "AccessDenied"}
    path = tmp_path / "conflict.json"
    path.write_text(json.dumps([*payload, conflict]), encoding="utf-8")
    result = run_cli(*CLOUDTRAIL_ARGS, str(path))
    assert result.returncode == 2
    assert result.stdout == ""
    assert "$[2]: conflicting events" in result.stderr


def test_scan_cloudtrail_rejects_iam_approvals() -> None:
    result = run_cli(
        *CLOUDTRAIL_ARGS, str(CLOUDTRAIL_EVENTS / "compliant.json"), *IAM_APPROVALS
    )
    assert result.returncode == 2
    assert result.stdout == ""
    assert "--approvals is only valid with --resource-type iam-event" in result.stderr
