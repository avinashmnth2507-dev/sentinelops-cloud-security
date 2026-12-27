"""SQLite implementation of the local event ledger."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from sentinelops.event_ledger import (
    EvaluationContext,
    LedgerEntry,
    LedgerError,
    LedgerTransaction,
    ProcessingStatus,
)
from sentinelops.normalized_events import EventKey

_APPLICATION_ID = 0x534F5053  # SOPS
_SCHEMA_VERSION = 1
_LOCK_TIMEOUT_SECONDS = 5


class SQLiteEventLedger:
    def __init__(self, path: Path) -> None:
        self.path = path

    @contextmanager
    def transaction(self, context: EvaluationContext) -> Iterator[LedgerTransaction]:
        with _write_transaction(self.path) as db:
            if _check_version(db, self.path, _SCHEMA_VERSION, allow_new=True):
                _check_context(db, context)
            else:
                _initialize(db, context, _SCHEMA_VERSION)
            yield _SQLiteTransaction(db)


@contextmanager
def _write_transaction(
    path: Path, *, existing: bool = False
) -> Iterator[sqlite3.Connection]:
    target = path.absolute()
    try:
        with (
            closing(
                sqlite3.connect(
                    f"{target.as_uri()}?mode=rw" if existing else target,
                    timeout=_LOCK_TIMEOUT_SECONDS,
                    autocommit=sqlite3.LEGACY_TRANSACTION_CONTROL,
                    uri=existing,
                )
            ) as db,
            db,
        ):
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("PRAGMA synchronous = FULL")
            # Serialize writers before any lookup, including schema initialization.
            db.execute("BEGIN IMMEDIATE")
            yield db
    except (sqlite3.Error, OSError) as error:
        raise LedgerError(f"state database {path}: {error}") from error


def _check_version(
    db: sqlite3.Connection, path: Path, expected: int, *, allow_new: bool = False
) -> bool:
    application_id = db.execute("PRAGMA application_id").fetchone()[0]
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if allow_new and application_id == 0 and version == 0 and path.stat().st_size == 0:
        return False
    if application_id != _APPLICATION_ID:
        raise LedgerError("state database is not a SentinelOps event ledger")
    if version != expected:
        raise LedgerError(
            f"unsupported state database schema version {version} "
            f"(expected {expected}); use a separate state database"
        )
    return True


def _check_context(db: sqlite3.Connection, context: EvaluationContext) -> None:
    actual = db.execute(
        "SELECT semantics_version, approvals_fingerprint FROM evaluation_context "
        "WHERE id = 1"
    ).fetchone()
    if actual != (context.semantics_version, context.approvals_fingerprint):
        raise LedgerError(
            "incompatible state database evaluation context "
            "(replay semantics or trusted approvals differ); use a separate state database"
        )


def _initialize(
    db: sqlite3.Connection, context: EvaluationContext, version: int
) -> None:
    db.execute(f"PRAGMA application_id = {_APPLICATION_ID}")
    db.execute(f"PRAGMA user_version = {version}")
    db.execute("""
        CREATE TABLE evaluation_context (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            semantics_version INTEGER NOT NULL,
            approvals_fingerprint TEXT NOT NULL CHECK (length(approvals_fingerprint) = 64)
        )
    """)
    db.execute(
        "INSERT INTO evaluation_context VALUES (1, ?, ?)",
        (context.semantics_version, context.approvals_fingerprint),
    )
    db.execute("""
        CREATE TABLE processed_events (
            recipient_account TEXT NOT NULL,
            region TEXT NOT NULL,
            event_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64),
            status TEXT NOT NULL CHECK (
                status IN ('evaluated', 'unsupported', 'snapshot_required', 'ignored')
            ),
            event_checks_evaluated INTEGER NOT NULL CHECK (event_checks_evaluated IN (0, 1)),
            PRIMARY KEY (recipient_account, region, event_id)
        ) WITHOUT ROWID
    """)


class _SQLiteTransaction:
    def __init__(self, db: sqlite3.Connection) -> None:
        self.db = db

    def lookup(self, key: EventKey) -> LedgerEntry | None:
        row = self.db.execute(
            "SELECT fingerprint, status, event_checks_evaluated FROM processed_events "
            "WHERE recipient_account = ? AND region = ? AND event_id = ?",
            key,
        ).fetchone()
        if row is None:
            return None
        fingerprint, status, evaluated = row
        return LedgerEntry(fingerprint, ProcessingStatus(status), bool(evaluated))

    def record(self, key: EventKey, entry: LedgerEntry) -> None:
        self.db.execute(
            "INSERT INTO processed_events VALUES (?, ?, ?, ?, ?, ?)",
            (*key, entry.fingerprint, entry.status, entry.event_checks_evaluated),
        )
