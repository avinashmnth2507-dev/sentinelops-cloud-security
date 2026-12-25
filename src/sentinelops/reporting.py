"""Render findings for terminal readers."""

from collections import Counter
from collections.abc import Sequence

from sentinelops.findings import Finding, Severity


def render_table(findings: Sequence[Finding[object]]) -> str:
    rows = [("POLICY ID", "SEVERITY", "RESOURCE ID", "DESCRIPTION")]
    rows.extend(
        (
            finding.policy_id,
            finding.severity,
            _terminal_text(finding.resource_id),
            finding.description,
        )
        for finding in findings
    )
    widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
    lines = [
        "  ".join(
            cell.ljust(width) for cell, width in zip(row, widths, strict=True)
        ).rstrip()
        for row in rows
    ]

    counts = Counter(finding.severity for finding in findings)
    totals = ", ".join(
        f"{severity}: {counts[severity]}" for severity in reversed(Severity)
    )
    return "\n".join([*lines, "", f"Total findings: {len(findings)} ({totals})"])


def _terminal_text(value: str) -> str:
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in value)
