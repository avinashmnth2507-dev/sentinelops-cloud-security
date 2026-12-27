"""Local SQLite storage for durable replay and its transactional outbox."""

import json
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from time import time

from sentinelops.event_ledger import EvaluationContext, LedgerError
from sentinelops.findings import Finding
from sentinelops.normalized_events import EventKey
from sentinelops.outbox import (
    DeliveryAttempt,
    DeliveryDisposition,
    DeliveryState,
    DurableEventTransaction,
    StoredFinding,
)
from sentinelops.sqlite_ledger import (
    _check_context,
    _check_version,
    _initialize,
    _SQLiteTransaction,
    _write_transaction,
)

_SCHEMA_VERSION = 2
MAX_ATTEMPTS = 3
LEASE_SECONDS = 30
RETRY_SECONDS = 5

_FINDING_COLUMNS = "f.finding_id, f.recipient_account, f.region, f.event_id, f.payload"


class SQLiteDurableStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    @contextmanager
    def transaction(
        self, context: EvaluationContext
    ) -> Iterator[DurableEventTransaction]:
        with _write_transaction(self.path) as db:
            if _check_version(db, self.path, _SCHEMA_VERSION, allow_new=True):
                _check_context(db, context)
                _check_tables(db)
            else:
                _initialize(db, context, _SCHEMA_VERSION)
                _initialize_outbox(db)
            yield _SQLiteDurableTransaction(db)

    @contextmanager
    def _open(self) -> Iterator[sqlite3.Connection]:
        with _write_transaction(self.path, existing=True) as db:
            _check_version(db, self.path, _SCHEMA_VERSION)
            _check_tables(db)
            yield db

    def get_finding(self, finding_id: str) -> StoredFinding | None:
        with self._open() as db:
            row = db.execute(
                f"SELECT {_FINDING_COLUMNS} FROM findings f WHERE f.finding_id = ?",
                (finding_id,),
            ).fetchone()
        return None if row is None else _finding(*row)

    def delivery_counts(self) -> dict[DeliveryState, int]:
        with self._open() as db:
            counts = dict(
                db.execute("SELECT state, count(*) FROM outbox GROUP BY state")
            )
        return {state: counts.get(state, 0) for state in DeliveryState}

    def expire_exhausted(self, limit: int, *, clock: Callable[[], float] = time) -> int:
        with self._open() as db:
            return db.execute(
                """
                UPDATE outbox SET state = 'failed', available_at = NULL,
                    failure_reason = 'final_lease_expired'
                WHERE delivery_id IN (
                    SELECT delivery_id FROM outbox
                    WHERE state = 'in_flight' AND attempt >= ? AND available_at <= ?
                    ORDER BY available_at, delivery_id LIMIT ?
                )
                """,
                (MAX_ATTEMPTS, clock(), limit),
            ).rowcount

    def claim(self, *, clock: Callable[[], float] = time) -> DeliveryAttempt | None:
        with self._open() as db:
            now = clock()
            row = db.execute(
                f"""
                SELECT o.delivery_id, o.attempt, {_FINDING_COLUMNS}
                FROM outbox o JOIN findings f ON f.finding_id = o.finding_id
                WHERE o.state IN ('pending', 'in_flight')
                    AND o.available_at <= ? AND o.attempt < ?
                ORDER BY o.available_at, o.delivery_id LIMIT 1
                """,
                (now, MAX_ATTEMPTS),
            ).fetchone()
            if row is None:
                return None
            delivery_id, previous_attempt, *finding = row
            attempt = previous_attempt + 1
            db.execute(
                "UPDATE outbox SET state = 'in_flight', attempt = ?, available_at = ? "
                "WHERE delivery_id = ?",
                (attempt, now + LEASE_SECONDS, delivery_id),
            )
            return DeliveryAttempt(delivery_id, _finding(*finding), attempt)

    def settle(
        self,
        delivery: DeliveryAttempt,
        disposition: DeliveryDisposition,
        *,
        clock: Callable[[], float] = time,
    ) -> DeliveryState | None:
        reason = None
        if disposition is DeliveryDisposition.ACK:
            state = DeliveryState.ACKNOWLEDGED
        elif disposition is DeliveryDisposition.REJECT:
            state = DeliveryState.FAILED
            reason = "destination_rejected"
        elif disposition is DeliveryDisposition.RETRY:
            if delivery.attempt < MAX_ATTEMPTS:
                state = DeliveryState.PENDING
            else:
                state = DeliveryState.FAILED
                reason = "attempts_exhausted"
        else:
            raise ValueError("invalid delivery disposition")

        with self._open() as db:
            # Authorize against the clock under the writer reservation. The
            # transaction can finish committing after this authorization.
            now = clock()
            available_at = (
                now + RETRY_SECONDS if state is DeliveryState.PENDING else None
            )
            updated = db.execute(
                """
                UPDATE outbox SET state = ?, available_at = ?, failure_reason = ?
                WHERE delivery_id = ? AND attempt = ? AND state = 'in_flight'
                    AND available_at > ?
                """,
                (
                    state,
                    available_at,
                    reason,
                    delivery.delivery_id,
                    delivery.attempt,
                    now,
                ),
            ).rowcount
            return state if updated else None


def _finding(
    finding_id: str, account: str, region: str, event_id: str, payload: str
) -> StoredFinding:
    return StoredFinding(finding_id, (account, region, event_id), json.loads(payload))


def _check_tables(db: sqlite3.Connection) -> None:
    names = {
        row[0]
        for row in db.execute("SELECT name FROM sqlite_schema WHERE type = 'table'")
    }
    if not {"evaluation_context", "processed_events", "findings", "outbox"} <= names:
        raise LedgerError("incomplete durable state database schema")


def _initialize_outbox(db: sqlite3.Connection) -> None:
    db.execute("""
        CREATE TABLE findings (
            finding_id TEXT PRIMARY KEY NOT NULL,
            recipient_account TEXT NOT NULL,
            region TEXT NOT NULL,
            event_id TEXT NOT NULL,
            payload TEXT NOT NULL,
            FOREIGN KEY (recipient_account, region, event_id)
                REFERENCES processed_events (recipient_account, region, event_id)
        ) WITHOUT ROWID
    """)
    db.execute("""
        CREATE TABLE outbox (
            delivery_id TEXT PRIMARY KEY NOT NULL,
            finding_id TEXT NOT NULL UNIQUE REFERENCES findings (finding_id),
            state TEXT NOT NULL CHECK (
                state IN ('pending', 'in_flight', 'acknowledged', 'failed')
            ),
            attempt INTEGER NOT NULL CHECK (attempt >= 0),
            available_at REAL,
            failure_reason TEXT,
            CHECK ((available_at IS NOT NULL) = (state IN ('pending', 'in_flight'))),
            CHECK ((failure_reason IS NOT NULL) = (state = 'failed'))
        ) WITHOUT ROWID
    """)
    db.execute("CREATE INDEX outbox_due ON outbox (available_at, delivery_id)")


class _SQLiteDurableTransaction(_SQLiteTransaction):
    def record_findings(
        self, key: EventKey, findings: tuple[Finding[object], ...]
    ) -> None:
        for finding in findings:
            finding_id = _identifier(
                "finding-v1", *key, finding.policy_id, finding.resource_id
            )
            delivery_id = _identifier("delivery-v1", finding_id)
            payload = json.dumps(asdict(finding), sort_keys=True, allow_nan=False)
            self.db.execute(
                "INSERT INTO findings VALUES (?, ?, ?, ?, ?)",
                (finding_id, *key, payload),
            )
            self.db.execute(
                "INSERT INTO outbox VALUES (?, ?, 'pending', 0, 0, NULL)",
                (delivery_id, finding_id),
            )


def _identifier(namespace: str, *parts: str) -> str:
    return sha256(json.dumps((namespace, *parts)).encode("ascii")).hexdigest()
