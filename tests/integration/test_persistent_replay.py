"""Exercise the persistent replay CLI and real SQLite transactions."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Event

import pytest

from sentinelops import replay, sqlite_ledger
from sentinelops.__main__ import main
from sentinelops.normalized_events import ReplayEvent

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "events"
APPROVALS = EXAMPLES / "iam" / "approvals.json"
MIXED = EXAMPLES / "replay" / "mixed.json"
QUIET = EXAMPLES / "replay" / "no-findings.json"


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "replay.sqlite3"


def _run(db: Path, batch: Path = MIXED, approvals: Path = APPROVALS) -> int:
    return main(
        [
            "replay",
            "--input",
            str(batch),
            "--approvals",
            str(approvals),
            "--state-db",
            str(db),
        ]
    )


def _json(path: Path) -> list | dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _keys(db_path: Path) -> list[tuple[str, str, str]]:
    with closing(sqlite3.connect(db_path)) as db:
        return db.execute(
            "SELECT recipient_account, region, event_id FROM processed_events "
            "ORDER BY recipient_account, region, event_id"
        ).fetchall()


def _report(capsys: pytest.CaptureFixture) -> dict:
    captured = capsys.readouterr()
    assert not captured.err
    return json.loads(captured.out)


def _error(capsys: pytest.CaptureFixture, message: str) -> None:
    captured = capsys.readouterr()
    assert not captured.out
    assert message in captured.err


def test_first_and_second_run_restore_pending_work_and_suppress_findings(
    db_path: Path, capsys: pytest.CaptureFixture
) -> None:
    assert _run(db_path) == 1
    first = _report(capsys)
    assert first["statistics"] == {
        "input_events": 12,
        "in_batch_duplicates": 1,
        "previously_processed_events": 0,
        "newly_evaluated_events": 11,
        "new_event_checks_evaluated": 8,
        "newly_emitted_findings": 8,
        "unresolved_snapshot_required_events": 2,
    }
    assert sum(len(event["findings"]) for event in first["events"]) == 8
    assert not any(event["previously_processed"] for event in first["events"])
    assert len(_keys(db_path)) == 11
    with closing(sqlite3.connect(db_path)) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (1,)
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute(
            "SELECT semantics_version, length(approvals_fingerprint) FROM evaluation_context"
        ).fetchall() == [(1, 64)]
        assert db.execute(
            "SELECT length(fingerprint), event_checks_evaluated FROM processed_events "
            "WHERE status = 'snapshot_required' ORDER BY event_checks_evaluated"
        ).fetchall() == [(64, 0), (64, 1)]
        assert {
            row[1] for row in db.execute("PRAGMA table_info(processed_events)")
        } == {
            "recipient_account",
            "region",
            "event_id",
            "fingerprint",
            "status",
            "event_checks_evaluated",
        }

    assert _run(db_path) == 0
    second = _report(capsys)
    assert second["statistics"] == {
        "input_events": 12,
        "in_batch_duplicates": 1,
        "previously_processed_events": 11,
        "newly_evaluated_events": 0,
        "new_event_checks_evaluated": 0,
        "newly_emitted_findings": 0,
        "unresolved_snapshot_required_events": 2,
    }
    assert second["events"] == [
        {**event, "previously_processed": True, "findings": []}
        for event in first["events"]
    ]


def test_raw_and_wrapped_fingerprints_match_with_new_delivery_id(
    db_path: Path, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    wrapped = next(
        event for event in _json(MIXED) if event.get("source") == "aws.signin"
    )
    raw = wrapped["detail"]
    batch = _write(tmp_path / "raw.json", [raw])
    assert _run(db_path, batch) == 1
    _report(capsys)

    wrapped["id"] = "redelivery"
    wrapped["detail"] = dict(reversed(list(raw.items())))
    batch = _write(tmp_path / "wrapped.json", [wrapped])
    assert _run(db_path, batch) == 0
    (event,) = _report(capsys)["events"]
    assert event["previously_processed"]
    assert event["record"]["envelopes"][0]["id"] == "redelivery"
    assert _keys(db_path) == [
        (raw["recipientAccountId"], raw["awsRegion"], raw["eventID"])
    ]


def test_mixed_new_and_previous_events_keep_scoped_identity(
    db_path: Path, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    raw = next(
        event["detail"] for event in _json(MIXED) if event.get("source") == "aws.signin"
    )
    batch = tmp_path / "scopes.json"
    assert _run(db_path, _write(batch, [raw])) == 1
    _report(capsys)
    assert (
        _run(
            db_path,
            _write(
                batch,
                [
                    raw,
                    {**raw, "awsRegion": "us-west-2"},
                    {**raw, "recipientAccountId": "999999999999"},
                ],
            ),
        )
        == 1
    )
    stats = _report(capsys)["statistics"]
    assert stats["previously_processed_events"] == 1
    assert stats["newly_evaluated_events"] == 2
    assert stats["newly_emitted_findings"] == 2
    assert len(_keys(db_path)) == 3


def test_previous_conflict_rejects_full_batch_before_routing(
    db_path: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = next(event for event in _json(MIXED) if "eventID" in event)
    batch = tmp_path / "batch.json"
    assert _run(db_path, _write(batch, [raw])) == 1
    _report(capsys)
    before = _keys(db_path)

    def unexpected_route(*args: object) -> None:
        pytest.fail("routed an event before checking all ledger conflicts")

    monkeypatch.setattr(replay.EventRouter, "route", unexpected_route)
    # A change to a field outside the detector projection still conflicts.
    _write(batch, [{**raw, "eventID": "a-new-event"}, {**raw, "extra": "changed"}])
    assert _run(db_path, batch) == 2
    _error(capsys, "conflicting CloudTrail record")
    assert _keys(db_path) == before


def test_semantically_equivalent_approvals_share_context(
    db_path: Path, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    [entry] = _json(APPROVALS)["ApprovedAttachments"]
    second = {**entry, "PrincipalName": "Other"}
    path = tmp_path / "approvals.json"
    assert (
        _run(db_path, QUIET, _write(path, {"ApprovedAttachments": [entry, second]}))
        == 0
    )
    _report(capsys)
    _write(path, {"ApprovedAttachments": [second, entry, second]})
    assert _run(db_path, QUIET, path) == 0
    assert _report(capsys)["statistics"]["previously_processed_events"] == 5


@pytest.mark.parametrize("changed", ["approvals", "semantics"])
def test_changed_context_is_rejected_even_for_empty_batch(
    db_path: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    changed: str,
) -> None:
    assert _run(db_path, QUIET) == 0
    _report(capsys)
    before = _keys(db_path)
    approvals = APPROVALS
    if changed == "approvals":
        approvals = _write(tmp_path / "approvals.json", {"ApprovedAttachments": []})
    else:
        monkeypatch.setattr(replay, "_EVALUATION_SEMANTICS_VERSION", 2)
    assert _run(db_path, _write(tmp_path / "empty.json", []), approvals) == 2
    _error(capsys, "incompatible state database evaluation context")
    assert _keys(db_path) == before


def test_invalid_input_and_approvals_never_open_the_ledger(
    db_path: Path, capsys: pytest.CaptureFixture
) -> None:
    assert _run(db_path, EXAMPLES / "replay" / "malformed.json") == 2
    _error(capsys, "conflicts with detail.recipientAccountId")
    assert not db_path.exists()
    assert _run(db_path, MIXED, EXAMPLES / "iam" / "malformed-approvals.json") == 2
    _error(capsys, "approval configuration")
    assert not db_path.exists()

    assert _run(db_path, QUIET) == 0
    _report(capsys)
    before = db_path.read_bytes()
    assert _run(db_path, EXAMPLES / "replay" / "malformed.json") == 2
    _error(capsys, "conflicts with detail.recipientAccountId")
    assert db_path.read_bytes() == before


def test_evaluation_failure_rolls_back_rows_and_new_schema(
    db_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    route = replay.EventRouter.route
    attempts = []

    def fail_on_second(
        router: replay.EventRouter, record: ReplayEvent
    ) -> replay.EventResult:
        attempts.append(record.event.key)
        if len(attempts) == 2:
            raise RuntimeError("detector failed")
        return route(router, record)

    with monkeypatch.context() as patch:
        patch.setattr(replay.EventRouter, "route", fail_on_second)
        assert _run(db_path) == 2
    _error(capsys, "event evaluation failed")
    assert len(attempts) == 2
    with closing(sqlite3.connect(db_path)) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (0,)
        assert db.execute("SELECT name FROM sqlite_schema").fetchall() == []
    assert _run(db_path) == 1
    assert _report(capsys)["statistics"]["newly_evaluated_events"] == 11


def test_database_write_failure_rolls_back_prior_inserts(
    db_path: Path, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    assert _run(db_path, QUIET) == 0
    _report(capsys)
    before = _keys(db_path)
    raw = next(event for event in _json(MIXED) if "eventID" in event)
    with closing(sqlite3.connect(db_path)) as db, db:
        db.execute("""
            CREATE TRIGGER fail_second BEFORE INSERT ON processed_events
            WHEN NEW.event_id = 'state-test-2'
            BEGIN
                SELECT RAISE(FAIL, 'injected write failure');
            END
        """)
    batch = _write(
        tmp_path / "batch.json",
        [
            {**raw, "eventID": "state-test-1"},
            {**raw, "eventID": "state-test-2"},
        ],
    )
    assert _run(db_path, batch) == 2
    _error(capsys, "injected write failure")
    assert _keys(db_path) == before


def test_failed_commit_rolls_back_when_a_reader_holds_the_database(
    db_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _run(db_path, QUIET) == 0
    _report(capsys)
    before = _keys(db_path)
    monkeypatch.setattr(sqlite_ledger, "_LOCK_TIMEOUT_SECONDS", 0.05)
    with closing(sqlite3.connect(db_path)) as reader, reader:
        reader.execute("BEGIN")
        reader.execute("SELECT * FROM processed_events").fetchall()
        assert _run(db_path) == 2
        _error(capsys, "database is locked")
    assert _keys(db_path) == before
    assert _run(db_path) == 1
    assert _report(capsys)["statistics"]["newly_emitted_findings"] == 8


def test_concurrent_independent_connections_only_route_once(
    db_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = next(event for event in _json(MIXED) if "eventID" in event)
    input_path = _write(tmp_path / "single.json", [raw])
    inside_route = Event()
    second_begin = Event()
    release = Event()
    route = replay.EventRouter.route
    connect = sqlite3.connect

    def trace(sql: str) -> None:
        if sql == "BEGIN IMMEDIATE" and inside_route.is_set():
            second_begin.set()

    def traced_connect(*args: object, **kwargs: object) -> sqlite3.Connection:
        db = connect(*args, **kwargs)
        db.set_trace_callback(trace)
        return db

    def paused_route(
        router: replay.EventRouter, record: ReplayEvent
    ) -> replay.EventResult:
        inside_route.set()
        assert release.wait(3)
        return route(router, record)

    def run() -> replay.PersistentReplayReport:
        return replay.replay_persistent_events(
            input_path, frozenset(), sqlite_ledger.SQLiteEventLedger(db_path)
        )

    monkeypatch.setattr(sqlite3, "connect", traced_connect)
    monkeypatch.setattr(replay.EventRouter, "route", paused_route)
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(run)
        try:
            assert inside_route.wait(3)
            second = executor.submit(run)
            assert second_begin.wait(3)
        finally:
            release.set()
        assert first.result().statistics.newly_emitted_findings == 2
        duplicate = second.result().statistics
        assert duplicate.previously_processed_events == 1
        assert duplicate.newly_evaluated_events == duplicate.newly_emitted_findings == 0
    assert len(_keys(db_path)) == 1


def test_unsupported_schema_version_is_rejected_without_changes(
    db_path: Path, capsys: pytest.CaptureFixture
) -> None:
    assert _run(db_path, QUIET) == 0
    _report(capsys)
    with closing(sqlite3.connect(db_path)) as db, db:
        db.execute("PRAGMA user_version = 99")
    before = db_path.read_bytes()
    assert _run(db_path, QUIET) == 2
    _error(capsys, "unsupported state database schema version 99")
    assert db_path.read_bytes() == before


@pytest.mark.parametrize("version", [0, 1])
def test_unrelated_sqlite_database_is_preserved(
    db_path: Path, capsys: pytest.CaptureFixture, version: int
) -> None:
    with closing(sqlite3.connect(db_path)) as db, db:
        db.execute(f"PRAGMA user_version = {version}")
        db.execute("CREATE TABLE user_data (value TEXT)")
        db.execute("INSERT INTO user_data VALUES ('existing data')")
    before = db_path.read_bytes()
    assert _run(db_path) == 2
    _error(capsys, "is not a SentinelOps event ledger")
    assert db_path.read_bytes() == before


def test_invalid_database_paths_return_cli_error(
    db_path: Path, capsys: pytest.CaptureFixture
) -> None:
    missing_parent = db_path.parent / "missing" / db_path.name
    assert _run(missing_parent) == 2
    _error(capsys, "unable to open database file")
    assert not missing_parent.exists()
    db_path.write_text("unrelated file", encoding="utf-8")
    assert _run(db_path) == 2
    _error(capsys, "file is not a database")
    assert db_path.read_text(encoding="utf-8") == "unrelated file"
