"""Run existing detectors over validated resource records."""

from collections.abc import Iterable, Iterator
from itertools import chain

from sentinelops.detectors.cloudtrail import CloudTrailDetector
from sentinelops.detectors.iam import IAMEventDetector, IAMPolicyDetector
from sentinelops.detectors.network import NetworkDetector
from sentinelops.detectors.s3 import S3Detector
from sentinelops.findings import Detector, Finding
from sentinelops.iam_events import AttachmentApprovals
from sentinelops.inventory import Inventory


def detect_all[ResourceT, EvidenceT](
    resources: Iterable[ResourceT], detector: Detector[ResourceT, EvidenceT]
) -> Iterator[Finding[EvidenceT]]:
    for resource in resources:
        yield from detector.detect(resource)


def scan_inventory(
    inventory: Inventory, approvals: AttachmentApprovals
) -> tuple[Finding[object], ...]:
    """Aggregate findings in section order, retaining distinct policy and event evidence."""
    findings = chain(
        detect_all(inventory.security_groups, NetworkDetector()),
        detect_all(inventory.s3_buckets, S3Detector()),
        detect_all(inventory.iam_policies, IAMPolicyDetector()),
        detect_all(inventory.iam_events, IAMEventDetector(approvals)),
        detect_all(inventory.cloudtrail_events, CloudTrailDetector()),
    )
    return tuple(dict.fromkeys(findings))
