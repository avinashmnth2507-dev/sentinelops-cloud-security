"""Evaluate S3 bucket policy status, public access block, and versioning."""

from dataclasses import dataclass

from sentinelops.findings import Finding, Severity
from sentinelops.s3_buckets import S3Bucket, VersioningStatus


@dataclass(frozen=True)
class S3Evidence:
    field: str
    observed: bool | str | None


class S3Detector:
    """Report one finding per matching policy and bucket."""

    def detect(self, resource: S3Bucket) -> tuple[Finding[S3Evidence], ...]:
        findings = []
        if resource.policy_is_public:
            findings.append(
                Finding(
                    policy_id="S3-001",
                    severity=Severity.CRITICAL,
                    resource_id=resource.resource_id,
                    description="The supplied S3 policy status classifies the bucket policy as public.",
                    evidence=(S3Evidence("PolicyStatus.IsPublic", True),),
                    recommended_action="Review the bucket policy and restrict unintended public grants.",
                )
            )

        disabled = resource.disabled_public_access_block_settings
        if disabled is None:
            block_evidence = (S3Evidence("PublicAccessBlockConfiguration", None),)
        else:
            block_evidence = tuple(
                S3Evidence(f"PublicAccessBlockConfiguration.{setting}", False)
                for setting in disabled
            )
        if block_evidence:
            findings.append(
                Finding(
                    policy_id="S3-002",
                    severity=Severity.HIGH,
                    resource_id=resource.resource_id,
                    description="Bucket-level S3 Block Public Access is absent or has disabled settings.",
                    evidence=block_evidence,
                    recommended_action="Configure all four bucket-level Block Public Access settings as enabled.",
                )
            )

        if resource.versioning is not VersioningStatus.ENABLED:
            findings.append(
                Finding(
                    policy_id="S3-003",
                    severity=Severity.MEDIUM,
                    resource_id=resource.resource_id,
                    description="Bucket versioning is inactive under the SentinelOps data-protection policy.",
                    evidence=(S3Evidence("Versioning.Status", resource.versioning),),
                    recommended_action="Enable bucket versioning to meet the SentinelOps policy.",
                )
            )

        return tuple(findings)
