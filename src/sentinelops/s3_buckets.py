"""Load and validate synthetic S3 bucket configuration snapshots."""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from sentinelops.fixtures import (
    FixtureError,
    expect_nonblank_string,
    expect_object,
    load_json_fixture,
)


class PublicAccessBlockSetting(StrEnum):
    BLOCK_PUBLIC_ACLS = "BlockPublicAcls"
    IGNORE_PUBLIC_ACLS = "IgnorePublicAcls"
    BLOCK_PUBLIC_POLICY = "BlockPublicPolicy"
    RESTRICT_PUBLIC_BUCKETS = "RestrictPublicBuckets"


class VersioningStatus(StrEnum):
    UNVERSIONED = "Unversioned"
    ENABLED = "Enabled"
    SUSPENDED = "Suspended"


@dataclass(frozen=True)
class S3Bucket:
    resource_id: str
    policy_is_public: bool
    disabled_public_access_block_settings: tuple[PublicAccessBlockSetting, ...] | None
    versioning: VersioningStatus


def load_s3_buckets(path: Path) -> tuple[S3Bucket, ...]:
    """Validate the entire fixture before returning any buckets."""
    return parse_s3_buckets(load_json_fixture(path))


def parse_s3_buckets(raw: object, *, path: str = "$") -> tuple[S3Bucket, ...]:
    """Normalize a single bucket or bucket array in resource ID order."""
    if not isinstance(raw, list):
        return (_parse_bucket(raw, path),)

    buckets: dict[str, S3Bucket] = {}
    for index, entry in enumerate(raw):
        entry_path = f"{path}[{index}]"
        bucket = _parse_bucket(entry, entry_path)
        if buckets.setdefault(bucket.resource_id, bucket) != bucket:
            raise FixtureError(
                f"{entry_path}: conflicting snapshots for {bucket.resource_id!r}"
            )
    return tuple(buckets[name] for name in sorted(buckets))


def _parse_bucket(raw: object, path: str) -> S3Bucket:
    bucket = expect_object(raw, path)
    resource_id = expect_nonblank_string(bucket.get("BucketName"), f"{path}.BucketName")
    policy_path = f"{path}.PolicyStatus"
    policy = expect_object(bucket.get("PolicyStatus"), policy_path)
    is_public = _boolean(policy.get("IsPublic"), f"{policy_path}.IsPublic")

    block_key = "PublicAccessBlockConfiguration"
    block_path = f"{path}.{block_key}"
    if block_key not in bucket:
        raise FixtureError(f"{block_path}: required (use null for confirmed absence)")
    block = bucket[block_key]
    disabled = None
    if block is not None:
        settings = expect_object(block, block_path)
        disabled = tuple(
            setting
            for setting in PublicAccessBlockSetting
            if not _boolean(settings.get(setting), f"{block_path}.{setting}")
        )

    versioning_path = f"{path}.Versioning"
    versioning = expect_object(bucket.get("Versioning"), versioning_path)
    try:
        status = VersioningStatus(versioning.get("Status"))
    except ValueError as error:
        raise FixtureError(
            f"{versioning_path}.Status: expected Unversioned, Enabled, or Suspended"
        ) from error
    return S3Bucket(resource_id, is_public, disabled, status)


def _boolean(value: object, path: str) -> bool:
    if not isinstance(value, bool):
        raise FixtureError(f"{path}: expected a boolean")
    return value
