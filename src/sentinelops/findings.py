"""Shared finding models and a detector contract for validated resources."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol


class Severity(StrEnum):
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class Finding[EvidenceT]:
    policy_id: str
    severity: Severity
    resource_id: str
    description: str
    evidence: tuple[EvidenceT, ...]
    recommended_action: str


class Detector[ResourceT, EvidenceT](Protocol):
    """Evaluate one validated resource and return findings in stable order."""

    def detect(self, resource: ResourceT) -> tuple[Finding[EvidenceT], ...]: ...
