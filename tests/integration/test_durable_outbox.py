"""Exercise transactional replay and delivery across independent SQLite connections."""

import json
import sqlite3
import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Event

import pytest

from sentinelops import replay, sqlite_ledger
from sentinelops.__main__ import main
from sentinelops.event_ledger import LedgerError
from sentinelops.iam_events import load_attachment_approvals
from sentinelops.outbox import (
    DeliveryAttempt,
    DeliveryDisposition,
    DeliveryState,
    drain_outbox,
)
from sentinelops.sqlite_ledger import SQLiteEventLedger
from sentinelops.sqlite_outbox import (
    LEASE_SECONDS,
    MAX_ATTEMPTS,
    RETRY_SECONDS,
    SQLiteDurableStore,
)

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "events"
APPROVALS = EXAMPLES / "lambda" / "approvals.json"
MIXED = EXAMPLES / "replay" / "mixed.json"


@pytest.fixture
def store(tmp_path: Path) -> SQLiteDurableStore:
    return SQLiteDurableStore(tmp_path / "durable ? #.sqlite")


def _batch(path: Path, *names: str) -> Path:
    payload = [
        json.loads((EXAMPLES / "lambda" / f"{name}.json").read_text()) for name in names
    ]
    path.write_text(json.dumps(payload))
    return path


def _process(
    store: SQLiteDurableStore, path: Path = MIXED
) -> replay.PersistentReplayReport:
    return replay.replay_durable_events(
        path, load_attachment_approvals(APPROVALS), store
    )


def _counts(store: SQLiteDurableStore) -> tuple[int, int, int]:
    with closing(sqlite3.connect(store.path)) as db:
        return (
            db.execute("SELECT count(*) FROM processed_events").fetchone()[0],
            db.execute("SELECT count(*) FROM findings").fetchone()[0],
            db.execute("SELECT count(*) FROM outbox").fetchone()[0],
        )


def _deliveries(store: SQLiteDurableStore) -> list[tuple[str, str]]:
    with closing(sqlite3.connect(store.path)) as db:
        return db.execute(
            "SELECT finding_id, delivery_id FROM outbox ORDER BY delivery_id"
        ).fetchall()


def _child(code: str, store: SQLiteDurableStore, *paths: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-c", code, str(store.path), *(str(path) for path in paths)],
        capture_output=True,
        timeout=10,
    )
    assert result.returncode == 91, result.stderr.decode()


def test_duplicate_fingerprints_findings_and_pending_snapshots(store, tmp_path):
    path = _batch(tmp_path / "batch.json", "multiple-findings", "snapshot-required")
    payload = json.loads(path.read_text())
    path.write_text(json.dumps([*payload, payload[0]["detail"]]))
    first = _process(store, path)
    assert first.statistics.in_batch_duplicates == 1
    assert first.statistics.newly_emitted_findings == 2
    assert first.statistics.unresolved_snapshot_required_events == 1
    assert _counts(store) == (2, 2, 2)
    ids = _deliveries(store)
    assert len({delivery_id for _, delivery_id in ids}) == 2
    findings = [store.get_finding(finding_id) for finding_id, _ in ids]
    assert {finding.payload["policy_id"] for finding in findings} == {
        "IAM-002",
        "LOG-001",
    }
    assert {finding.event_key[2] for finding in findings} == {
        payload[0]["detail"]["eventID"]
    }
    assert store.get_finding("missing") is None

    payload[0]["id"] = "new-wrapper-id"
    path.write_text(json.dumps(payload))
    again = _process(store, path)
    assert again.statistics.previously_processed_events == 2
    assert again.statistics.newly_emitted_findings == 0
    assert again.statistics.unresolved_snapshot_required_events == 1
    assert _deliveries(store) == ids

    separate = SQLiteDurableStore(tmp_path / "second.sqlite")
    _process(separate, path)
    assert _deliveries(separate) == ids

    raw = payload[0]["detail"]
    path.write_text(
        json.dumps([{**raw, "eventID": "new"}, {**raw, "extra": "different"}])
    )
    with pytest.raises(LedgerError, match="conflicting CloudTrail record"):
        _process(store, path)
    assert _counts(store) == (2, 2, 2)
    assert _deliveries(store) == ids


def test_scoped_approvals_are_enforced_and_bound(store, tmp_path):
    path = _batch(tmp_path / "batch.json", "approved-account", "other-account")
    report = _process(store, path)
    assert report.statistics.newly_emitted_findings == 1
    [(finding_id, _)] = _deliveries(store)
    finding = store.get_finding(finding_id)
    assert finding.payload["policy_id"] == "IAM-003"
    assert finding.event_key[0] == "444455556666"

    changed = tmp_path / "changed.json"
    changed.write_text('{"SchemaVersion": 1, "ApprovedAttachments": []}')
    before = store.path.read_bytes()
    with pytest.raises(
        LedgerError, match="incompatible state database evaluation context"
    ):
        replay.replay_durable_events(path, load_attachment_approvals(changed), store)
    assert store.path.read_bytes() == before
    with pytest.raises(LedgerError, match="requires account-scoped"):
        replay.replay_durable_events(path, frozenset(), store)


def test_outbox_insertion_failure_rolls_back_events_and_findings(store, tmp_path):
    _process(store, _batch(tmp_path / "quiet.json", "snapshot-required"))
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("""
            CREATE TRIGGER fail_second BEFORE INSERT ON outbox
            WHEN (SELECT count(*) FROM outbox) = 1
            BEGIN
                SELECT RAISE(FAIL, 'injected outbox failure');
            END
        """)
    path = _batch(tmp_path / "batch.json", "multiple-findings")
    with pytest.raises(LedgerError, match="injected outbox failure"):
        _process(store, path)
    assert _counts(store) == (1, 0, 0)
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("DROP TRIGGER fail_second")
    assert _process(store, path).statistics.newly_emitted_findings == 2
    assert _counts(store) == (2, 2, 2)


def test_failed_durable_commit_preserves_all_three_tables(store, tmp_path, monkeypatch):
    _process(store, _batch(tmp_path / "quiet.json", "snapshot-required"))
    path = _batch(tmp_path / "batch.json", "multiple-findings")
    monkeypatch.setattr(sqlite_ledger, "_LOCK_TIMEOUT_SECONDS", 0.05)
    with closing(sqlite3.connect(store.path)) as reader, reader:
        reader.execute("BEGIN")
        assert reader.execute("SELECT count(*) FROM outbox").fetchone() == (0,)
        with pytest.raises(LedgerError, match="database is locked"):
            _process(store, path)
    assert _counts(store) == (1, 0, 0)
    assert _process(store, path).statistics.newly_emitted_findings == 2


def test_process_exit_before_commit_then_after_commit_before_report(store, tmp_path):
    path = _batch(tmp_path / "batch.json", "multiple-findings")
    _child(
        """
import os, sys
from pathlib import Path
from sentinelops.iam_events import load_attachment_approvals
from sentinelops.replay import replay_durable_events
from sentinelops.sqlite_outbox import SQLiteDurableStore, _SQLiteDurableTransaction
original = _SQLiteDurableTransaction.record_findings

def interrupt(self, key, findings):
    original(self, key, findings)
    os._exit(91)

_SQLiteDurableTransaction.record_findings = interrupt
db, batch, approvals = map(Path, sys.argv[1:])
replay_durable_events(batch, load_attachment_approvals(approvals), SQLiteDurableStore(db))
""",
        store,
        path,
        APPROVALS,
    )
    with closing(sqlite3.connect(store.path)) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (0,)
        assert db.execute("SELECT name FROM sqlite_schema").fetchall() == []

    _child(
        """
import os, sys
from pathlib import Path
from sentinelops.iam_events import load_attachment_approvals
from sentinelops.replay import replay_durable_events
from sentinelops.sqlite_outbox import SQLiteDurableStore
db, batch, approvals = map(Path, sys.argv[1:])
replay_durable_events(batch, load_attachment_approvals(approvals), SQLiteDurableStore(db))
os._exit(91)
""",
        store,
        path,
        APPROVALS,
    )
    assert _process(store, path).statistics.previously_processed_events == 1
    assert _counts(store) == (1, 2, 2)
    destination = Mock()
    assert drain_outbox(store, destination, limit=2).acknowledged == 2
    assert {d.delivery_id for d in destination.received} == {
        delivery_id for _, delivery_id in _deliveries(store)
    }


def test_concurrent_replays_and_claims_use_independent_connections(store, tmp_path):
    path = _batch(tmp_path / "batch.json", "multiple-findings")
    with ThreadPoolExecutor(max_workers=2) as pool:
        runs = [
            pool.submit(_process, SQLiteDurableStore(store.path), path)
            for _ in range(2)
        ]
        assert sorted(
            run.result().statistics.newly_emitted_findings for run in runs
        ) == [0, 2]
        claims = list(
            pool.map(
                lambda _: SQLiteDurableStore(store.path).claim(clock=lambda: 100),
                range(3),
            )
        )
    assert _counts(store) == (1, 2, 2)
    assert sum(claim is None for claim in claims) == 1
    assert len({claim.delivery_id for claim in claims if claim is not None}) == 2


class Mock:
    def __init__(self, disposition=DeliveryDisposition.ACK):
        self.disposition = disposition
        self.received: list[DeliveryAttempt] = []

    def deliver(self, attempt):
        self.received.append(attempt)
        if isinstance(self.disposition, Exception):
            raise self.disposition
        return self.disposition


@pytest.mark.parametrize(
    "response", [DeliveryDisposition.RETRY, RuntimeError("offline"), None]
)
def test_delivery_retry_requires_ack_and_keeps_stable_id(store, tmp_path, response):
    _process(store, _batch(tmp_path / "batch.json", "other-account"))
    mock = Mock(response)
    first = drain_outbox(store, mock, limit=1, clock=lambda: 100)
    assert first.attempted == first.retry_scheduled == 1
    assert store.delivery_counts()[DeliveryState.PENDING] == 1
    assert (
        drain_outbox(
            store, mock, limit=1, clock=lambda: 100 + RETRY_SECONDS - 1
        ).attempted
        == 0
    )
    mock.disposition = DeliveryDisposition.ACK
    assert (
        drain_outbox(
            store, mock, limit=1, clock=lambda: 100 + RETRY_SECONDS
        ).acknowledged
        == 1
    )
    original, retried = mock.received
    assert original.delivery_id == retried.delivery_id
    assert original.finding == retried.finding
    assert (original.attempt, retried.attempt) == (1, 2)
    assert drain_outbox(store, mock, limit=1, clock=lambda: 500).attempted == 0
    assert store.delivery_counts()[DeliveryState.ACKNOWLEDGED] == 1


def test_interrupted_delivery_is_reclaimed_and_stale_acks_are_fenced(store, tmp_path):
    _process(store, _batch(tmp_path / "batch.json", "other-account"))
    receipt = tmp_path / "receipt.json"
    _child(
        """
import json, os, sys
from pathlib import Path
from sentinelops.outbox import drain_outbox
from sentinelops.sqlite_outbox import SQLiteDurableStore

class InterruptedMock:
    def deliver(self, delivery):
        Path(sys.argv[2]).write_text(json.dumps(delivery.delivery_id))
        os._exit(91)

drain_outbox(SQLiteDurableStore(Path(sys.argv[1])), InterruptedMock(), limit=1, clock=lambda: 100)
""",
        store,
        receipt,
    )
    assert store.delivery_counts()[DeliveryState.IN_FLIGHT] == 1
    assert store.claim(clock=lambda: 100 + LEASE_SECONDS - 1) is None
    original_id = json.loads(receipt.read_text())

    class RecoveredMock(Mock):
        def deliver(self, attempt):
            stale = DeliveryAttempt(original_id, attempt.finding, 1)
            assert (
                store.settle(
                    stale, DeliveryDisposition.ACK, clock=lambda: 100 + LEASE_SECONDS
                )
                is None
            )
            return super().deliver(attempt)

    mock = RecoveredMock()
    result = drain_outbox(store, mock, limit=1, clock=lambda: 100 + LEASE_SECONDS)
    assert result.acknowledged == 1
    [retried] = mock.received
    assert (retried.delivery_id, retried.attempt) == (original_id, 2)
    assert store.get_finding(retried.finding.finding_id) == retried.finding


def test_adapter_refuses_an_invalid_acknowledgement(store, tmp_path):
    _process(store, _batch(tmp_path / "batch.json", "other-account"))
    delivery = store.claim(clock=lambda: 100)
    with pytest.raises(ValueError, match="invalid delivery disposition"):
        store.settle(delivery, "ack", clock=lambda: 100)
    assert store.delivery_counts()[DeliveryState.IN_FLIGHT] == 1
    assert (
        store.settle(delivery, DeliveryDisposition.ACK, clock=lambda: 100)
        is DeliveryState.ACKNOWLEDGED
    )


def test_worker_reports_lease_lost_when_ack_arrives_at_expiration(store, tmp_path):
    _process(store, _batch(tmp_path / "batch.json", "other-account"))
    timestamps = iter([100, 100, 100 + LEASE_SECONDS])
    result = drain_outbox(store, Mock(), limit=1, clock=lambda: next(timestamps))
    assert result.attempted == result.lease_lost == 1
    assert store.delivery_counts()[DeliveryState.IN_FLIGHT] == 1


def _run_behind_writer[T](
    store: SQLiteDurableStore,
    monkeypatch: pytest.MonkeyPatch,
    operation: Callable[[Callable[[], float]], T],
    *,
    before: float,
    after: float,
) -> T:
    """Advance the test clock while an independent connection holds the writer lock."""
    now = before
    sampled: list[float] = []
    waiting = Event()
    connect = sqlite3.connect

    def clock() -> float:
        sampled.append(now)
        return now

    def trace(sql: str) -> None:
        if sql == "BEGIN IMMEDIATE":
            waiting.set()

    def traced_connect(*args, **kwargs) -> sqlite3.Connection:
        db = connect(*args, **kwargs)
        db.set_trace_callback(trace)
        return db

    with (
        closing(connect(store.path)) as blocker,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        blocker.execute("BEGIN IMMEDIATE")
        with monkeypatch.context() as patch:
            patch.setattr(sqlite3, "connect", traced_connect)
            future = pool.submit(operation, clock)
            try:
                assert waiting.wait(3)
                assert not sampled, (
                    "the operation sampled time before acquiring the writer lock"
                )
                now = after
            finally:
                blocker.rollback()
            result = future.result(timeout=5)
    assert sampled == [after]
    return result


@pytest.mark.parametrize(
    ("disposition", "offset", "expected"),
    [
        pytest.param(
            DeliveryDisposition.ACK,
            -1,
            DeliveryState.ACKNOWLEDGED,
            id="ack-before-expiry",
        ),
        pytest.param(DeliveryDisposition.ACK, 0, None, id="ack-at-expiry"),
        pytest.param(DeliveryDisposition.ACK, 1, None, id="ack-after-expiry"),
        pytest.param(DeliveryDisposition.RETRY, 0, None, id="retry-at-expiry"),
        pytest.param(DeliveryDisposition.REJECT, 0, None, id="reject-at-expiry"),
        pytest.param(
            DeliveryDisposition.RETRY,
            -1,
            DeliveryState.PENDING,
            id="retry-before-expiry",
        ),
    ],
)
def test_settlement_uses_clock_after_writer_lock(
    store, tmp_path, monkeypatch, disposition, offset, expected
):
    _process(store, _batch(tmp_path / "batch.json", "other-account"))
    original = store.claim(clock=lambda: 100)
    expires = 100 + LEASE_SECONDS
    authorized_at = expires + offset
    worker = SQLiteDurableStore(store.path)
    result = _run_behind_writer(
        store,
        monkeypatch,
        lambda clock: worker.settle(original, disposition, clock=clock),
        before=expires - 2,
        after=authorized_at,
    )

    assert result is expected
    assert store.get_finding(original.finding.finding_id) == original.finding
    if expected is None:
        assert store.delivery_counts()[DeliveryState.IN_FLIGHT] == 1
        reclaimed = store.claim(clock=lambda: authorized_at)
        assert reclaimed.delivery_id == original.delivery_id
        assert reclaimed.attempt == original.attempt + 1
        assert (
            store.settle(original, DeliveryDisposition.ACK, clock=lambda: authorized_at)
            is None
        )
        assert (
            store.settle(
                reclaimed, DeliveryDisposition.ACK, clock=lambda: authorized_at
            )
            is DeliveryState.ACKNOWLEDGED
        )
    elif expected is DeliveryState.PENDING:
        assert store.claim(clock=lambda: authorized_at + RETRY_SECONDS - 1) is None
        retry = store.claim(clock=lambda: authorized_at + RETRY_SECONDS)
        assert retry.delivery_id == original.delivery_id
        assert retry.attempt == original.attempt + 1
    else:
        assert store.delivery_counts()[DeliveryState.ACKNOWLEDGED] == 1


def test_claim_reclaims_and_starts_lease_after_writer_lock(
    store, tmp_path, monkeypatch
):
    _process(store, _batch(tmp_path / "batch.json", "other-account"))
    original = store.claim(clock=lambda: 100)
    expires = 100 + LEASE_SECONDS
    worker = SQLiteDurableStore(store.path)
    reclaimed = _run_behind_writer(
        store,
        monkeypatch,
        lambda clock: worker.claim(clock=clock),
        before=expires - 2,
        after=expires,
    )
    assert reclaimed.delivery_id == original.delivery_id
    assert reclaimed.attempt == original.attempt + 1
    assert (
        worker.settle(
            reclaimed,
            DeliveryDisposition.ACK,
            clock=lambda: expires + LEASE_SECONDS - 1,
        )
        is DeliveryState.ACKNOWLEDGED
    )


def test_final_lease_recovery_uses_clock_after_writer_lock(
    store, tmp_path, monkeypatch
):
    _process(store, _batch(tmp_path / "batch.json", "other-account"))
    for attempt in range(MAX_ATTEMPTS):
        delivery = store.claim(clock=lambda: 100 + attempt * LEASE_SECONDS)
        assert delivery.attempt == attempt + 1
    expires = 100 + MAX_ATTEMPTS * LEASE_SECONDS
    worker = SQLiteDurableStore(store.path)
    expired = _run_behind_writer(
        store,
        monkeypatch,
        lambda clock: worker.expire_exhausted(1, clock=clock),
        before=expires - 2,
        after=expires,
    )
    assert expired == 1
    assert store.delivery_counts()[DeliveryState.FAILED] == 1
    assert store.get_finding(delivery.finding.finding_id) == delivery.finding


@pytest.mark.parametrize(
    ("mode", "reason"),
    [
        ("retry", "attempts_exhausted"),
        ("reject", "destination_rejected"),
        ("abandon", "final_lease_expired"),
    ],
)
def test_terminal_failures_retain_findings(store, tmp_path, mode, reason):
    _process(store, _batch(tmp_path / "batch.json", "other-account"))
    if mode == "abandon":
        for attempt in range(MAX_ATTEMPTS):
            claimed = store.claim(clock=lambda: 100 + attempt * LEASE_SECONDS)
            assert claimed.attempt == attempt + 1
        report = drain_outbox(
            store, Mock(), limit=1, clock=lambda: 100 + MAX_ATTEMPTS * LEASE_SECONDS
        )
        assert report.expired_exhausted == 1
        assert report.attempted == 0
    else:
        mock = Mock(DeliveryDisposition(mode))
        attempts = MAX_ATTEMPTS if mode == "retry" else 1
        for attempt in range(attempts):
            report = drain_outbox(
                store, mock, limit=1, clock=lambda: 100 + attempt * RETRY_SECONDS
            )
        assert report.failed == 1
    assert store.delivery_counts()[DeliveryState.FAILED] == 1
    assert store.claim(clock=lambda: 1000) is None
    [(finding_id, _)] = _deliveries(store)
    assert store.get_finding(finding_id).payload["policy_id"] == "IAM-003"
    with closing(sqlite3.connect(store.path)) as db:
        assert db.execute("SELECT failure_reason FROM outbox").fetchone() == (reason,)


def test_old_and_new_schemas_reject_cross_use_without_writes(store, tmp_path):
    legacy = SQLiteEventLedger(tmp_path / "legacy.sqlite")
    approvals = load_attachment_approvals(APPROVALS)
    replay.replay_persistent_events(MIXED, approvals, legacy)
    old_bytes = legacy.path.read_bytes()
    with pytest.raises(
        LedgerError, match="unsupported state database schema version 1"
    ):
        _process(SQLiteDurableStore(legacy.path))
    with pytest.raises(
        LedgerError, match="unsupported state database schema version 1"
    ):
        SQLiteDurableStore(legacy.path).claim()
    assert legacy.path.read_bytes() == old_bytes
    assert (
        replay.replay_persistent_events(
            MIXED, approvals, legacy
        ).statistics.previously_processed_events
        == 11
    )

    _process(store)
    new_bytes = store.path.read_bytes()
    with pytest.raises(
        LedgerError, match="unsupported state database schema version 2"
    ):
        replay.replay_persistent_events(MIXED, approvals, SQLiteEventLedger(store.path))
    assert store.path.read_bytes() == new_bytes


def test_durable_schema_validation_rejects_unknown_or_incomplete_database(store):
    with pytest.raises(LedgerError, match="unable to open database file"):
        store.delivery_counts()
    assert not store.path.exists()
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute("CREATE TABLE unrelated (value TEXT)")
    before = store.path.read_bytes()
    with pytest.raises(LedgerError, match="is not a SentinelOps event ledger"):
        _process(store)
    assert store.path.read_bytes() == before

    alternate = SQLiteDurableStore(store.path.with_name("incomplete.sqlite"))
    _process(alternate)
    with closing(sqlite3.connect(alternate.path)) as db, db:
        db.execute("DROP TABLE outbox")
    with pytest.raises(LedgerError, match="incomplete durable state database schema"):
        _process(alternate)


def test_outbox_cli_drains_bounded_json_lines(store, tmp_path, capsys):
    path = _batch(tmp_path / "batch.json", "multiple-findings")
    args = [
        "replay",
        "--input",
        str(path),
        "--approvals",
        str(APPROVALS),
        "--durable-db",
        str(store.path),
    ]
    assert main(args) == 1
    assert (
        json.loads(capsys.readouterr().out)["statistics"]["newly_emitted_findings"] == 2
    )
    assert main(args) == 0
    capsys.readouterr()
    assert main(["outbox", "status", "--db", str(store.path)]) == 0
    assert json.loads(capsys.readouterr().out)["pending"] == 2

    args = ["outbox", "drain", "--db", str(store.path), "--limit"]
    assert main([*args, "1", "--mock", "ack"]) == 0
    mock, report = map(json.loads, capsys.readouterr().out.splitlines())
    assert mock["mock_delivery"]["attempt"] == 1
    assert report["delivery_report"]["acknowledged"] == 1
    assert main([*args, "1", "--mock", "reject"]) == 1
    assert (
        json.loads(capsys.readouterr().out.splitlines()[-1])["delivery_report"][
            "failed"
        ]
        == 1
    )
    assert main([*args, "0", "--mock", "ack"]) == 2
    assert "delivery limit" in capsys.readouterr().err
    assert main(["outbox", "status", "--db", str(tmp_path / "missing")]) == 2
    assert "unable to open database file" in capsys.readouterr().err
