"""Storage contract for atomic replay deduplication."""

from contextlib import AbstractContextManager
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from sentinelops.normalized_events import EventKey


class ProcessingStatus(StrEnum):
    EVALUATED = "evaluated"
    UNSUPPORTED = "unsupported"
    SNAPSHOT_REQUIRED = "snapshot_required"
    IGNORED = "ignored"


@dataclass(frozen=True)
class EvaluationContext:
    semantics_version: int
    approvals_fingerprint: str


@dataclass(frozen=True)
class LedgerEntry:
    fingerprint: str
    status: ProcessingStatus
    event_checks_evaluated: bool


class LedgerError(RuntimeError):
    """The batch could not be processed against the ledger."""


class LedgerTransaction(Protocol):
    def lookup(self, key: EventKey) -> LedgerEntry | None: ...

    def record(self, key: EventKey, entry: LedgerEntry) -> None: ...


class EventLedger(Protocol):
    def transaction(
        self, context: EvaluationContext
    ) -> AbstractContextManager[LedgerTransaction]:
        """Bind or verify context and atomically commit all records on success.

        Lookups and writes must be isolated from competing replay transactions.
        A failed commit or an exception in the block must discard all writes.
        """
        ...
