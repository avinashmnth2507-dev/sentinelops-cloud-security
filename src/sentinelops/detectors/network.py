"""Detect unrestricted ingress in normalized EC2 security groups."""

from dataclasses import dataclass

from sentinelops.findings import Finding, Severity
from sentinelops.security_groups import SecurityGroup

_SSH = 22
_RDP = 3389
_PUBLIC_CIDRS = {4: "0.0.0.0/0", 6: "::/0"}
_TCP_POLICIES = (
    ("NET-001", 4, (_SSH,), "Public IPv4 TCP ingress allows SSH."),
    ("NET-002", 4, (_RDP,), "Public IPv4 TCP ingress allows RDP."),
    ("NET-004", 6, (_SSH, _RDP), "Public IPv6 TCP ingress allows SSH or RDP."),
)


@dataclass(frozen=True)
class IngressEvidence:
    cidr: str
    protocol: str
    ports: tuple[int, ...] | None


class NetworkDetector:
    """Report one finding per policy and group."""

    def detect(self, resource: SecurityGroup) -> tuple[Finding[IngressEvidence], ...]:
        all_protocols: set[int] = set()
        tcp_ports: dict[int, set[int]] = {4: set(), 6: set()}
        for permission in resource.ingress:
            for family in {
                network.version
                for network in permission.networks
                if network.prefixlen == 0
            }:
                if permission.protocol == -1:
                    all_protocols.add(family)
                elif permission.tcp_ports is not None:
                    start, end = permission.tcp_ports
                    tcp_ports[family].update(
                        port for port in (_SSH, _RDP) if start <= port <= end
                    )

        findings = []
        if all_protocols:
            findings.append(
                Finding(
                    policy_id="NET-003",
                    severity=Severity.CRITICAL,
                    resource_id=resource.resource_id,
                    description="Public ingress allows all IP protocols.",
                    evidence=tuple(
                        IngressEvidence(_PUBLIC_CIDRS[family], "-1", None)
                        for family in sorted(all_protocols)
                    ),
                    recommended_action=(
                        "Remove unrestricted all-protocol ingress and allow only the "
                        "required protocols and ports from trusted sources."
                    ),
                )
            )

        for policy_id, family, ports, description in _TCP_POLICIES:
            matched = tuple(port for port in ports if port in tcp_ports[family])
            if matched and family not in all_protocols:
                findings.append(
                    Finding(
                        policy_id=policy_id,
                        severity=Severity.HIGH,
                        resource_id=resource.resource_id,
                        description=description,
                        evidence=(
                            IngressEvidence(_PUBLIC_CIDRS[family], "tcp", matched),
                        ),
                        recommended_action=(
                            "Restrict administrative TCP access on the listed ports "
                            "to trusted source ranges or private access paths."
                        ),
                    )
                )

        return tuple(sorted(findings, key=lambda finding: finding.policy_id))
