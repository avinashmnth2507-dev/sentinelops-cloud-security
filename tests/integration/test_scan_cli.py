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
