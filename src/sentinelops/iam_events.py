"""Validate local CloudTrail-style events and a separate attachment allowlist."""

import re
from dataclasses import dataclass
from enum import StrEnum
from operator import attrgetter
from pathlib import Path

from sentinelops.events import (
    EventIdentity,
    Outcome,
    completed_call_outcome,
    optional_string,
    parse_identity,
    validate_account_id,
)
from sentinelops.fixtures import (
    FixtureError,
    JSONObject,
    expect_array,
    expect_nonblank_string,
    expect_object,
    load_json_fixture,
    parse_unique_records,
)

_PRINCIPAL_NAME = re.compile(r"[A-Za-z0-9_+=,.@-]+")
_POLICY_ARN = re.compile(
    r"arn:aws(?:-[a-z0-9]+)*:iam::(?:aws|[0-9]{12}):policy/"
    r"(?:[!-~]+/)?[A-Za-z0-9_+=,.@-]+"
)


class PrincipalType(StrEnum):
    ROLE = "Role"
    USER = "User"
    GROUP = "Group"


_ATTACH_EVENTS = {f"Attach{kind}Policy": kind for kind in PrincipalType}
ATTACHMENT_ACTIONS = frozenset(_ATTACH_EVENTS)


@dataclass(frozen=True)
class Attachment:
    principal_type: PrincipalType
    principal_name: str
    policy_arn: str


SCOPED_APPROVALS_VERSION = 1


@dataclass(frozen=True)
class ScopedAttachmentApprovals:
    attachments: frozenset[tuple[str, Attachment]]


type AttachmentApprovals = frozenset[Attachment] | ScopedAttachmentApprovals


@dataclass(frozen=True)
class IAMEvent:
    event_id: str
    event_time: str | None
    event_source: str
    event_name: str
    identity: EventIdentity
    outcome: Outcome
    error_code: str | None
    attachment: Attachment | None
    recipient_account_id: str | None = None


def load_iam_events(
    path: Path, *, require_recipient: bool = False
) -> tuple[IAMEvent, ...]:
    return parse_iam_events(
        load_json_fixture(path), require_recipient=require_recipient
    )


def parse_iam_events(
    raw: object, *, path: str = "$", require_recipient: bool = False
) -> tuple[IAMEvent, ...]:
    def parse(record: object, record_path: str) -> IAMEvent:
        return parse_iam_event(record, record_path, require_recipient=require_recipient)

    return parse_unique_records(raw, parse, attrgetter("event_id"), "events", path=path)


def load_attachment_approvals(
    path: Path, *, require_scoped: bool = False
) -> AttachmentApprovals:
    """Load exact legacy or versioned account-scoped approvals from a trusted file."""
    try:
        config = expect_object(load_json_fixture(path), "$")
        if "SchemaVersion" in config:
            return _parse_scoped_approvals(config)
        if require_scoped:
            raise FixtureError("$.SchemaVersion: required for account-scoped approvals")
        if set(config) != {"ApprovedAttachments"}:
            raise FixtureError("$: expected only ApprovedAttachments")
        approvals_path = "$.ApprovedAttachments"
        entries = expect_array(config["ApprovedAttachments"], approvals_path)
        return frozenset(
            _parse_approval(raw, f"{approvals_path}[{index}]")
            for index, raw in enumerate(entries)
        )
    except (FixtureError, OSError, UnicodeError) as error:
        raise FixtureError(f"approval configuration {path}: {error}") from error


def _parse_scoped_approvals(config: JSONObject) -> ScopedAttachmentApprovals:
    if set(config) != {"SchemaVersion", "ApprovedAttachments"}:
        raise FixtureError("$: expected exactly SchemaVersion and ApprovedAttachments")
    version = config["SchemaVersion"]
    if type(version) is not int or version != SCOPED_APPROVALS_VERSION:
        raise FixtureError("$.SchemaVersion: expected integer 1")

    approvals_path = "$.ApprovedAttachments"
    entries = expect_array(config["ApprovedAttachments"], approvals_path)
    attachments: set[tuple[str, Attachment]] = set()
    for index, raw in enumerate(entries):
        path = f"{approvals_path}[{index}]"
        entry = expect_object(raw, path)
        account = _recipient_account(
            entry.get("RecipientAccountId"), f"{path}.RecipientAccountId"
        )
        attachment = _parse_approval(
            {key: value for key, value in entry.items() if key != "RecipientAccountId"},
            path,
        )
        attachments.add((account, attachment))
    return ScopedAttachmentApprovals(frozenset(attachments))


def _recipient_account(raw: object, path: str) -> str:
    account = expect_nonblank_string(raw, path)
    validate_account_id(account, path)
    return account


def _parse_approval(raw: object, path: str) -> Attachment:
    entry = expect_object(raw, path)
    if set(entry) != {"PrincipalType", "PrincipalName", "PolicyArn"}:
        raise FixtureError(
            f"{path}: expected exactly PrincipalType, PrincipalName, and PolicyArn"
        )
    try:
        kind = PrincipalType(entry["PrincipalType"])
    except ValueError as error:
        raise FixtureError(
            f"{path}.PrincipalType: expected Role, User, or Group"
        ) from error
    return _parse_attachment(entry, kind, "PrincipalName", "PolicyArn", path)


def parse_iam_event(
    raw: object, path: str, *, require_recipient: bool = False
) -> IAMEvent:
    event = expect_object(raw, path)
    event_id = expect_nonblank_string(event.get("eventID"), f"{path}.eventID")
    event_time = optional_string(event, "eventTime", path)
    source = expect_nonblank_string(event.get("eventSource"), f"{path}.eventSource")
    name = expect_nonblank_string(event.get("eventName"), f"{path}.eventName")
    identity = parse_identity(event.get("userIdentity"), f"{path}.userIdentity")
    outcome, error_code = completed_call_outcome(event, path)
    if source == "signin.amazonaws.com" and name == "ConsoleLogin":
        outcome = _console_login_outcome(event.get("responseElements"), outcome, path)

    attachment = None
    kind = _ATTACH_EVENTS.get(name) if source == "iam.amazonaws.com" else None
    if kind is not None:
        attachment = _parse_event_attachment(
            event.get("requestParameters"), kind, outcome, f"{path}.requestParameters"
        )

    recipient = None
    if require_recipient and attachment is not None and outcome is Outcome.SUCCESS:
        recipient = _recipient_account(
            event.get("recipientAccountId"), f"{path}.recipientAccountId"
        )
    return IAMEvent(
        event_id,
        event_time,
        source,
        name,
        identity,
        outcome,
        error_code,
        attachment,
        recipient,
    )


def _console_login_outcome(raw: object, outcome: Outcome, path: str) -> Outcome:
    response_path = f"{path}.responseElements"
    response = {} if raw is None else expect_object(raw, response_path)
    if "ConsoleLogin" not in response:
        return Outcome.FAILED if outcome is Outcome.FAILED else Outcome.UNKNOWN
    result = response["ConsoleLogin"]
    if result == "Failure":
        return Outcome.FAILED
    if result != "Success":
        raise FixtureError(f"{response_path}.ConsoleLogin: expected Success or Failure")
    if outcome is Outcome.FAILED:
        raise FixtureError(
            f"{response_path}.ConsoleLogin: success conflicts with an error field"
        )
    return Outcome.SUCCESS


def _parse_event_attachment(
    raw: object, kind: PrincipalType, outcome: Outcome, path: str
) -> Attachment | None:
    if raw is None and outcome is Outcome.FAILED:
        return None
    params = expect_object(raw, path)
    name_field = f"{kind.lower()}Name"
    if outcome is Outcome.SUCCESS or {name_field, "policyArn"} <= params.keys():
        return _parse_attachment(params, kind, name_field, "policyArn", path)

    # Validate any available target fields in a failed request.
    if name_field in params:
        _principal_name(params[name_field], f"{path}.{name_field}")
    if "policyArn" in params:
        _policy_arn(params["policyArn"], f"{path}.policyArn")
    return None


def _parse_attachment(
    params: JSONObject, kind: PrincipalType, name_field: str, arn_field: str, path: str
) -> Attachment:
    return Attachment(
        kind,
        _principal_name(params.get(name_field), f"{path}.{name_field}"),
        _policy_arn(params.get(arn_field), f"{path}.{arn_field}"),
    )


def _principal_name(raw: object, path: str) -> str:
    name = expect_nonblank_string(raw, path)
    if not _PRINCIPAL_NAME.fullmatch(name):
        raise FixtureError(f"{path}: expected an exact IAM principal name")
    return name


def _policy_arn(raw: object, path: str) -> str:
    arn = expect_nonblank_string(raw, path)
    if not _POLICY_ARN.fullmatch(arn) or "*" in arn or "?" in arn:
        raise FixtureError(f"{path}: expected an exact IAM managed policy ARN")
    return arn
