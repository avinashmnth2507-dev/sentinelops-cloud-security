"""Resolve pending state checks through a typed, read-only snapshot boundary."""

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Protocol

from sentinelops.detectors.network import NetworkDetector
from sentinelops.detectors.s3 import S3Detector
from sentinelops.findings import Finding
from sentinelops.normalized_events import NormalizedEvent
from sentinelops.s3_buckets import S3Bucket
from sentinelops.security_groups import SecurityGroup

MAX_SNAPSHOT_AGE = timedelta(hours=24)


class ResourceType(StrEnum):
    SECURITY_GROUP = "security_group"
    S3_BUCKET = "s3_bucket"


_RESOURCE_IDS = {
    ResourceType.SECURITY_GROUP: re.compile(r"sg-(?:[0-9a-f]{8}|[0-9a-f]{17})"),
    ResourceType.S3_BUCKET: re.compile(
        r"(?!.*\.\.)(?![0-9]+(?:\.[0-9]+){3}$)[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"
    ),
}


@dataclass(frozen=True)
class ResourceKey:
    account_id: str
    region: str
    resource_type: ResourceType
    resource_id: str


@dataclass(frozen=True)
class ResourceSnapshot:
    key: ResourceKey
    captured_at: datetime
    configuration: SecurityGroup | S3Bucket


class LookupFailure(StrEnum):
    MISSING = "missing_snapshot"
    INVALID = "invalid_snapshot"
    SCOPE_MISMATCH = "scope_mismatch"
    ACCESS_DENIED = "access_denied"
    PROVIDER_ERROR = "provider_error"


class ResourceSnapshotProvider(Protocol):
    def lookup(self, key: ResourceKey) -> ResourceSnapshot | LookupFailure:
        """Return validated observed state for this exact key or an explicit failure."""
        ...


class DiscoveryStatus(StrEnum):
    EVALUATED_NO_FINDINGS = "evaluated_no_findings"
    EVALUATED_WITH_FINDINGS = "evaluated_with_findings"
    UNRESOLVED_TARGET = "unresolved_target"
    STALE = "stale_snapshot"


@dataclass(frozen=True)
class DiscoveryResult:
    status: DiscoveryStatus | LookupFailure
    findings: tuple[Finding[object], ...] = ()
    captured_at: datetime | None = None

    @property
    def evaluated(self) -> bool:
        return self.status in (
            DiscoveryStatus.EVALUATED_NO_FINDINGS,
            DiscoveryStatus.EVALUATED_WITH_FINDINGS,
        )


def valid_resource_id(kind: ResourceType, value: str) -> bool:
    return _RESOURCE_IDS[kind].fullmatch(value) is not None


def discover_resource(
    event: NormalizedEvent,
    provider: ResourceSnapshotProvider,
    evaluation_time: datetime,
) -> DiscoveryResult:
    """Evaluate an event already routed as snapshot-required."""
    if evaluation_time.utcoffset() is None:
        raise ValueError("Snapshot evaluation time must be timezone-aware")
    if event.event_source == "ec2.amazonaws.com":
        kind, resource_id = ResourceType.SECURITY_GROUP, event.group_id
    else:
        kind, resource_id = ResourceType.S3_BUCKET, event.bucket_name
    if resource_id is None or not valid_resource_id(kind, resource_id):
        return DiscoveryResult(DiscoveryStatus.UNRESOLVED_TARGET)

    key = ResourceKey(event.recipient_account_id, event.aws_region, kind, resource_id)
    try:
        snapshot = provider.lookup(key)
    except Exception:
        return DiscoveryResult(LookupFailure.PROVIDER_ERROR)
    if isinstance(snapshot, LookupFailure):
        return DiscoveryResult(snapshot)
    if not isinstance(snapshot, ResourceSnapshot):
        return DiscoveryResult(LookupFailure.INVALID)
    if (snapshot.key.resource_type, snapshot.key.resource_id) != (kind, resource_id):
        return DiscoveryResult(LookupFailure.INVALID)
    if snapshot.key != key:
        return DiscoveryResult(LookupFailure.SCOPE_MISMATCH)

    resource = snapshot.configuration
    expected_type = SecurityGroup if kind is ResourceType.SECURITY_GROUP else S3Bucket
    if not isinstance(resource, expected_type) or resource.resource_id != resource_id:
        return DiscoveryResult(LookupFailure.INVALID)
    captured = snapshot.captured_at
    if captured.utcoffset() is None or captured > evaluation_time:
        return DiscoveryResult(LookupFailure.INVALID)
    if (
        evaluation_time - captured > MAX_SNAPSHOT_AGE
        or captured < datetime.fromisoformat(event.event_time)
    ):
        return DiscoveryResult(DiscoveryStatus.STALE, captured_at=captured)

    if isinstance(resource, SecurityGroup):
        findings = NetworkDetector().detect(resource)
    else:
        findings = S3Detector().detect(resource)
    status = (
        DiscoveryStatus.EVALUATED_WITH_FINDINGS
        if findings
        else DiscoveryStatus.EVALUATED_NO_FINDINGS
    )
    return DiscoveryResult(status, findings, captured)
