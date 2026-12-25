"""Validate the unified inventory envelope and reporting behavior."""

from dataclasses import replace

import pytest

from sentinelops.findings import Finding, Severity
from sentinelops.fixtures import FixtureError
from sentinelops.inventory import Inventory, parse_inventory
from sentinelops.reporting import render_table
from sentinelops.scanner import scan_inventory

SECTIONS = (
    "security_groups",
    "s3_buckets",
    "iam_policies",
    "iam_events",
    "cloudtrail_events",
)


@pytest.fixture
def empty_inventory() -> dict:
    return {"schema_version": 1, **dict.fromkeys(SECTIONS, [])}


def test_parse_empty_inventory(empty_inventory: dict) -> None:
    assert parse_inventory(empty_inventory) == Inventory((), (), (), (), ())


@pytest.mark.parametrize("raw", [[], None, "inventory"])
def test_inventory_requires_an_object(raw: object) -> None:
    with pytest.raises(FixtureError, match=r"^\$: expected an object$"):
        parse_inventory(raw)


@pytest.mark.parametrize("version", [0, 2, "1", 1.0, True, None])
def test_inventory_requires_supported_integer_version(
    empty_inventory: dict, version: object
) -> None:
    empty_inventory["schema_version"] = version
    with pytest.raises(FixtureError, match=r"\$\.schema_version: expected integer 1"):
        parse_inventory(empty_inventory)


@pytest.mark.parametrize("field", ["schema_version", *SECTIONS])
def test_inventory_requires_all_fields(empty_inventory: dict, field: str) -> None:
    del empty_inventory[field]
    with pytest.raises(FixtureError, match=rf"\$\.{field}: required"):
        parse_inventory(empty_inventory)


@pytest.mark.parametrize("section", SECTIONS)
def test_inventory_sections_require_arrays(empty_inventory: dict, section: str) -> None:
    empty_inventory[section] = {"Records": []}
    with pytest.raises(FixtureError, match=rf"\$\.{section}: expected an array"):
        parse_inventory(empty_inventory)


def test_inventory_rejects_unknown_fields_and_embedded_approvals(
    empty_inventory: dict,
) -> None:
    empty_inventory.update({"extra": [], "ApprovedAttachments": []})
    with pytest.raises(
        FixtureError, match="unsupported field.*ApprovedAttachments, extra"
    ):
        parse_inventory(empty_inventory)


def test_table_escapes_control_characters_from_resources() -> None:
    items = [
        Finding(
            "IAM-001",
            Severity.HIGH,
            "line\n\x1b[31m\u202e",
            "Description",
            (),
            "Action",
        )
    ]
    output = render_table(items)
    assert r"line\n\x1b[31m\u202e" in output
    assert len(output.splitlines()) == 4


def test_orchestrator_deduplicates_identical_findings(empty_inventory: dict) -> None:
    empty_inventory["iam_events"] = [
        {
            "eventID": "root-attachment",
            "eventSource": "iam.amazonaws.com",
            "eventName": "AttachRolePolicy",
            "userIdentity": {"type": "Root", "accountId": "111122223333"},
            "requestParameters": {
                "roleName": "ExampleRole",
                "policyArn": "arn:aws:iam::aws:policy/PowerUserAccess",
            },
        }
    ]
    inventory = parse_inventory(empty_inventory)
    repeated = replace(inventory, iam_events=inventory.iam_events * 2)
    assert scan_inventory(repeated, frozenset()) == scan_inventory(
        inventory, frozenset()
    )
    assert [item.policy_id for item in scan_inventory(repeated, frozenset())] == [
        "IAM-002",
        "IAM-003",
    ]
