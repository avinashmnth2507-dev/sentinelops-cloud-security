"""Persistence and acknowledgement contracts for durable replay."""

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from enum import StrEnum
from time import time
from typing import Protocol

from sentinelops.event_ledger import EvaluationContext, LedgerTransaction
from sentinelops.findings import Finding
from sentinelops.fixtures import JSONObject
from sentinelops.normalized_events import EventKey

MAX_DELIVERY_BATCH = 1000


@dataclass(frozen=True)
class StoredFinding:
    finding_id: str
    event_key: EventKey
    payload: JSONObject


class FindingsStore(Protocol):
    def get_finding(self, finding_id: str) -> StoredFinding | None: ...


class DurableEventTransaction(LedgerTransaction, Protocol):
    def record_findings(
        self, key: EventKey, findings: tuple[Finding[object], ...]
    ) -> None:
        """Persist findings and enqueue deliveries in the event transaction."""
        ...


class DurableEventStore(Protocol):
    def transaction(
        self, context: EvaluationContext
    ) -> AbstractContextManager[DurableEventTransaction]: ...


class DeliveryState(StrEnum):
    PENDING = "pending"
    IN_FLIGHT = "in_flight"
    ACKNOWLEDGED = "acknowledged"
    FAILED = "failed"


class DeliveryDisposition(StrEnum):
    ACK = "ack"
    RETRY = "retry"
    REJECT = "reject"


@dataclass(frozen=True)
class DeliveryAttempt:
    delivery_id: str
    finding: StoredFinding
    attempt: int


class DeliveryDestination(Protocol):
    def deliver(self, delivery: DeliveryAttempt) -> DeliveryDisposition:
        """Acknowledge only after acceptance. Use delivery_id for deduplication."""
        ...


class DeliveryStore(Protocol):
    def expire_exhausted(self, limit: int, *, clock: Callable[[], float]) -> int: ...

    def claim(self, *, clock: Callable[[], float]) -> DeliveryAttempt | None: ...

    def settle(
        self,
        delivery: DeliveryAttempt,
        disposition: DeliveryDisposition,
        *,
        clock: Callable[[], float],
    ) -> DeliveryState | None:
        """Sample the clock under the write lock and settle the live attempt."""
        ...


@dataclass(frozen=True)
class DeliveryReport:
    attempted: int
    acknowledged: int
    retry_scheduled: int
    failed: int
    lease_lost: int
    expired_exhausted: int


def drain_outbox(
    store: DeliveryStore,
    destination: DeliveryDestination,
    *,
    limit: int,
    clock: Callable[[], float] = time,
) -> DeliveryReport:
    """Bound sends and recovery work. Destination calls run outside transactions."""
    if not 1 <= limit <= MAX_DELIVERY_BATCH:
        raise ValueError(f"delivery limit must be between 1 and {MAX_DELIVERY_BATCH}")

    expired = store.expire_exhausted(limit, clock=clock)
    settled: list[DeliveryState | None] = []
    for _ in range(limit):
        delivery = store.claim(clock=clock)
        if delivery is None:
            break
        try:
            disposition = destination.deliver(delivery)
        except Exception:
            disposition = DeliveryDisposition.RETRY
        if not isinstance(disposition, DeliveryDisposition):
            disposition = DeliveryDisposition.RETRY
        settled.append(store.settle(delivery, disposition, clock=clock))
    return DeliveryReport(
        attempted=len(settled),
        acknowledged=settled.count(DeliveryState.ACKNOWLEDGED),
        retry_scheduled=settled.count(DeliveryState.PENDING),
        failed=settled.count(DeliveryState.FAILED),
        lease_lost=settled.count(None),
        expired_exhausted=expired,
    )
