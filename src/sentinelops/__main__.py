"""Command-line entry point for SentinelOps."""

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import asdict
from pathlib import Path

from sentinelops import __version__
from sentinelops.detectors.network import NetworkDetector
from sentinelops.detectors.s3 import S3Detector
from sentinelops.findings import Detector
from sentinelops.fixtures import FixtureError
from sentinelops.s3_buckets import load_s3_buckets
from sentinelops.security_groups import load_security_groups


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
    scan = subcommands.add_parser("scan", help="Scan a local resource JSON fixture.")
    scan.add_argument(
        "--input", required=True, type=Path, help="Path to the JSON fixture."
    )
    scan.add_argument(
        "--resource-type",
        choices=("security-group", "s3"),
        default="security-group",
        help="Resource fixture type (default: security-group).",
    )
    args = parser.parse_args(argv)
    if args.command == "scan":
        if args.resource_type == "s3":
            return _scan(args.input, load_s3_buckets, S3Detector())
        return _scan(args.input, load_security_groups, NetworkDetector())
    parser.print_help()
    return 0


def _scan[ResourceT, EvidenceT](
    path: Path,
    load: Callable[[Path], tuple[ResourceT, ...]],
    detector: Detector[ResourceT, EvidenceT],
) -> int:
    try:
        resources = load(path)
    except (FixtureError, OSError, UnicodeError) as error:
        print(f"sentinelops scan: {path}: {error}", file=sys.stderr)
        return 2

    findings = [
        asdict(finding)
        for resource in resources
        for finding in detector.detect(resource)
    ]
    print(json.dumps(findings, indent=2))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
