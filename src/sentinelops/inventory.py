"""Validate the versioned envelope for supplied resource snapshots and events."""

from dataclasses import dataclass
from pathlib import Path

from sentinelops.cloudtrail_events import CloudTrailEvent, parse_cloudtrail_events
from sentinelops.fixtures import (
    FixtureError,
    expect_array,
    expect_object,
    load_json_fixture,
)
from sentinelops.iam_events import IAMEvent, parse_iam_events
from sentinelops.iam_policies import IAMPolicy, parse_iam_policies
from sentinelops.s3_buckets import S3Bucket, parse_s3_buckets
from sentinelops.security_groups import SecurityGroup, parse_security_groups

_SECTIONS = (
    "security_groups",
    "s3_buckets",
    "iam_policies",
    "iam_events",
    "cloudtrail_events",
)


@dataclass(frozen=True)
class Inventory:
    security_groups: tuple[SecurityGroup, ...]
    s3_buckets: tuple[S3Bucket, ...]
    iam_policies: tuple[IAMPolicy, ...]
    iam_events: tuple[IAMEvent, ...]
    cloudtrail_events: tuple[CloudTrailEvent, ...]


def load_inventory(path: Path, *, require_recipient: bool = False) -> Inventory:
    """Read and validate every required section before returning an inventory."""
    return parse_inventory(load_json_fixture(path), require_recipient=require_recipient)


def parse_inventory(raw: object, *, require_recipient: bool = False) -> Inventory:
    inventory = expect_object(raw, "$")
    if "schema_version" not in inventory:
        raise FixtureError("$.schema_version: required field")
    version = inventory["schema_version"]
    if type(version) is not int or version != 1:
        raise FixtureError("$.schema_version: expected integer 1")

    unknown = inventory.keys() - {"schema_version", *_SECTIONS}
    if unknown:
        raise FixtureError(f"$: unsupported field(s): {', '.join(sorted(unknown))}")

    sections = {}
    for name in _SECTIONS:
        path = f"$.{name}"
        if name not in inventory:
            raise FixtureError(f"{path}: required section")
        sections[name] = expect_array(inventory[name], path)

    return Inventory(
        security_groups=parse_security_groups(
            sections["security_groups"], path="$.security_groups"
        ),
        s3_buckets=parse_s3_buckets(sections["s3_buckets"], path="$.s3_buckets"),
        iam_policies=parse_iam_policies(
            sections["iam_policies"], path="$.iam_policies"
        ),
        iam_events=parse_iam_events(
            sections["iam_events"],
            path="$.iam_events",
            require_recipient=require_recipient,
        ),
        cloudtrail_events=parse_cloudtrail_events(
            sections["cloudtrail_events"], path="$.cloudtrail_events"
        ),
    )
