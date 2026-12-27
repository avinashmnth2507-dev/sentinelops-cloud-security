"""Command-line entry point for SentinelOps."""

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from sentinelops import __version__
from sentinelops.cloudtrail_events import load_cloudtrail_events
from sentinelops.detectors.cloudtrail import CloudTrailDetector
from sentinelops.detectors.iam import IAMEventDetector, IAMPolicyDetector
from sentinelops.detectors.network import NetworkDetector
from sentinelops.detectors.s3 import S3Detector
from sentinelops.event_ledger import LedgerError
from sentinelops.findings import Finding
from sentinelops.fixtures import FixtureError
from sentinelops.iam_events import (
    AttachmentApprovals,
    ScopedAttachmentApprovals,
    load_attachment_approvals,
    load_iam_events,
)
from sentinelops.iam_policies import load_iam_policies
from sentinelops.inventory import load_inventory
from sentinelops.outbox import (
    MAX_DELIVERY_BATCH,
    DeliveryAttempt,
    DeliveryDisposition,
    drain_outbox,
)
from sentinelops.replay import (
    PersistentReplayReport,
    ReplayEvaluationError,
    ReplayReport,
    replay_durable_events,
    replay_events,
    replay_persistent_events,
)
from sentinelops.reporting import render_table
from sentinelops.s3_buckets import load_s3_buckets
from sentinelops.scanner import detect_all, scan_inventory
from sentinelops.security_groups import load_security_groups
from sentinelops.sqlite_ledger import SQLiteEventLedger
from sentinelops.sqlite_outbox import SQLiteDurableStore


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
        choices=(
            "security-group",
            "s3",
            "iam-policy",
            "iam-event",
            "cloudtrail-event",
            "inventory",
        ),
        default="security-group",
        help="Resource fixture type (default: security-group).",
    )
    scan.add_argument(
        "--approvals",
        type=Path,
        help="Trusted local JSON allowlist for iam-event and inventory scans.",
    )
    scan.add_argument(
        "--format",
        choices=("json", "table"),
        default="json",
        help="Output format (default: json).",
    )
    replay = subcommands.add_parser(
        "replay", help="Replay a local batch of activity events."
    )
    replay.add_argument(
        "--input", required=True, type=Path, help="Path to the JSON event batch."
    )
    replay.add_argument(
        "--approvals", required=True, type=Path, help="Trusted local JSON allowlist."
    )
    storage = replay.add_mutually_exclusive_group()
    storage.add_argument(
        "--state-db", type=Path, help="Optional local SQLite event ledger path."
    )
    storage.add_argument(
        "--durable-db", type=Path, help="Local SQLite event, finding, and outbox path."
    )
    outbox = subcommands.add_parser(
        "outbox", help="Inspect or deliver local outbox records."
    )
    actions = outbox.add_subparsers(dest="action", required=True)
    status = actions.add_parser("status", help="Count records by delivery state.")
    status.add_argument("--db", type=Path, required=True)
    drain = actions.add_parser(
        "drain", help="Send a bounded batch to the offline mock."
    )
    drain.add_argument("--db", type=Path, required=True)
    drain.add_argument(
        "--limit", type=int, default=10, help=f"Send limit (1–{MAX_DELIVERY_BATCH})."
    )
    drain.add_argument(
        "--mock",
        type=DeliveryDisposition,
        choices=list(DeliveryDisposition),
        required=True,
        help="Explicit acknowledgement to simulate after writing a mock delivery to stdout.",
    )
    args = parser.parse_args(argv)
    if args.command == "replay":
        return _run_replay(args.input, args.approvals, args.state_db, args.durable_db)
    if args.command == "outbox":
        store = SQLiteDurableStore(args.db)
        if args.action == "status":
            return _outbox_status(store)
        return _outbox_drain(store, args.limit, args.mock)
    if args.command != "scan":
        parser.print_help()
        return 0

    approvals: AttachmentApprovals = frozenset()
    if args.resource_type in ("iam-event", "inventory"):
        if args.approvals is None:
            scan.error("--approvals is required for IAM event approval configuration")
        try:
            approvals = load_attachment_approvals(args.approvals)
        except FixtureError as error:
            print(f"sentinelops scan: {error}", file=sys.stderr)
            return 2
    elif args.approvals is not None:
        scan.error(
            "--approvals is only valid with --resource-type iam-event or inventory"
        )

    try:
        findings = _collect_findings(args.resource_type, args.input, approvals)
    except (FixtureError, OSError, UnicodeError) as error:
        print(f"sentinelops scan: {args.input}: {error}", file=sys.stderr)
        return 2
    if args.format == "table":
        print(render_table(findings))
    else:
        print(json.dumps([asdict(finding) for finding in findings], indent=2))
    return 1 if findings else 0


def _run_replay(
    path: Path, approvals_path: Path, state_db: Path | None, durable_db: Path | None
) -> int:
    report: ReplayReport | PersistentReplayReport
    try:
        approvals = load_attachment_approvals(approvals_path)
        if durable_db is not None:
            report = replay_durable_events(
                path, approvals, SQLiteDurableStore(durable_db)
            )
            findings = report.statistics.newly_emitted_findings
        elif state_db is not None:
            report = replay_persistent_events(
                path, approvals, SQLiteEventLedger(state_db)
            )
            findings = report.statistics.newly_emitted_findings
        else:
            report = replay_events(path, approvals)
            findings = report.statistics.findings
    except (
        FixtureError,
        OSError,
        UnicodeError,
        LedgerError,
        ReplayEvaluationError,
    ) as error:
        print(f"sentinelops replay: {path}: {error}", file=sys.stderr)
        return 2
    print(json.dumps(asdict(report), indent=2))
    return 1 if findings else 0


def _outbox_status(store: SQLiteDurableStore) -> int:
    try:
        counts = store.delivery_counts()
    except LedgerError as error:
        print(f"sentinelops outbox: {error}", file=sys.stderr)
        return 2
    print(json.dumps(counts))
    return 0


class _MockDestination:
    def __init__(self, disposition: DeliveryDisposition) -> None:
        self.disposition = disposition

    def deliver(self, delivery: DeliveryAttempt) -> DeliveryDisposition:
        print(json.dumps({"mock_delivery": asdict(delivery)}), flush=True)
        return self.disposition


def _outbox_drain(
    store: SQLiteDurableStore, limit: int, disposition: DeliveryDisposition
) -> int:
    try:
        report = drain_outbox(store, _MockDestination(disposition), limit=limit)
    except (LedgerError, ValueError) as error:
        print(f"sentinelops outbox: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"delivery_report": asdict(report)}))
    return int(
        bool(
            report.retry_scheduled
            or report.failed
            or report.lease_lost
            or report.expired_exhausted
        )
    )


def _collect_findings(
    resource_type: str, path: Path, approvals: AttachmentApprovals
) -> tuple[Finding[object], ...]:
    scoped = isinstance(approvals, ScopedAttachmentApprovals)
    if resource_type == "inventory":
        return scan_inventory(load_inventory(path, require_recipient=scoped), approvals)
    if resource_type == "iam-event":
        return tuple(
            detect_all(
                load_iam_events(path, require_recipient=scoped),
                IAMEventDetector(approvals),
            )
        )
    if resource_type == "cloudtrail-event":
        return tuple(detect_all(load_cloudtrail_events(path), CloudTrailDetector()))
    if resource_type == "iam-policy":
        return tuple(detect_all(load_iam_policies(path), IAMPolicyDetector()))
    if resource_type == "s3":
        return tuple(detect_all(load_s3_buckets(path), S3Detector()))
    return tuple(detect_all(load_security_groups(path), NetworkDetector()))


if __name__ == "__main__":
    raise SystemExit(main())
