"""Command-line entry point for SentinelOps."""

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from sentinelops import __version__
from sentinelops.detectors.network import IngressEvidence, NetworkDetector
from sentinelops.findings import Detector
from sentinelops.security_groups import (
    FixtureError,
    SecurityGroup,
    load_security_groups,
)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the requested command."""
    parser = argparse.ArgumentParser(
        prog="sentinelops",
        description="Local-first AWS security detection.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    subcommands = parser.add_subparsers(dest="command")
    scan = subcommands.add_parser(
        "scan", help="Scan an EC2 security group JSON fixture."
    )
    scan.add_argument(
        "--input", required=True, type=Path, help="Path to the JSON fixture."
    )
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _scan(args.input)
    parser.print_help()
    return 0


def _scan(path: Path) -> int:
    try:
        groups = load_security_groups(path)
    except (FixtureError, OSError, UnicodeError) as error:
        print(f"sentinelops scan: {path}: {error}", file=sys.stderr)
        return 2

    detector: Detector[SecurityGroup, IngressEvidence] = NetworkDetector()
    findings = [
        asdict(finding) for group in groups for finding in detector.detect(group)
    ]
    print(json.dumps(findings, indent=2))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
