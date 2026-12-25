"""Validate local CloudTrail-style events and a separate attachment allowlist."""

import re
from dataclasses import dataclass
from enum import StrEnum
from operator import attrgetter
from pathlib import Path

from sentinelops.fixtures import (
    FixtureError,
    JSONObject,
    expect_array,
    expect_nonblank_string,
    expect_object,
    load_json_fixture,
    parse_unique_records,
)

_ACCOUNT_ID = re.compile(r"[0-9]{12}")
_PRINCIPAL_NAME = re.compile(r"[A-Za-z0-9_+=,.@-]+")
_POLICY_ARN = re.compile(
    r"arn:aws(?:-[a-z0-9]+)*:iam::(?:aws|[0-9]{12}):policy/"
    r"(?:[!-~]+/)?[A-Za-z0-9_+=,.@-]+"
)


class PrincipalType(StrEnum):
    ROLE = "Role"
    USER = "User"
    GROUP = "Group"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILED = "failed"
    UNKNOWN = "unknown"


_ATTACH_EVENTS = {f"Attach{kind}Policy": kind for kind in PrincipalType}


@dataclass(frozen=True)
class Attachment:
    principal_type: PrincipalType
    principal_name: str
    policy_arn: str


@dataclass(frozen=True)
class EventIdentity:
    identity_type: str | None
    account_id: str | None
    arn: str | None
    principal_id: str | None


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


def load_iam_events(path: Path) -> tuple[IAMEvent, ...]:
    return parse_unique_records(
        load_json_fixture(path), _parse_event, attrgetter("event_id"), "events"
    )


def load_attachment_approvals(path: Path) -> frozenset[Attachment]:
    """Load exact approval tuples from a trusted local configuration file."""
    try:
        config = expect_object(load_json_fixture(path), "$")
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


def _parse_event(raw: object, path: str) -> IAMEvent:
    event = expect_object(raw, path)
    event_id = expect_nonblank_string(event.get("eventID"), f"{path}.eventID")
    event_time = _optional_string(event, "eventTime", path)
    source = expect_nonblank_string(event.get("eventSource"), f"{path}.eventSource")
    name = expect_nonblank_string(event.get("eventName"), f"{path}.eventName")
    identity = _parse_identity(event.get("userIdentity"), f"{path}.userIdentity")
    error_code = _optional_string(event, "errorCode", path)
    error_message = _optional_string(event, "errorMessage", path)
    outcome = Outcome.FAILED if error_code or error_message else Outcome.SUCCESS
    if source == "signin.amazonaws.com" and name == "ConsoleLogin":
        outcome = _console_login_outcome(event.get("responseElements"), outcome, path)

    attachment = None
    kind = _ATTACH_EVENTS.get(name) if source == "iam.amazonaws.com" else None
    if kind is not None:
        attachment = _parse_event_attachment(
            event.get("requestParameters"), kind, outcome, f"{path}.requestParameters"
        )

    return IAMEvent(
        event_id, event_time, source, name, identity, outcome, error_code, attachment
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


def _parse_identity(raw: object, path: str) -> EventIdentity:
    identity = expect_object(raw, path)
    kind = _optional_string(identity, "type", path)
    account = _optional_string(identity, "accountId", path)
    arn = _optional_string(identity, "arn", path)
    principal = _optional_string(identity, "principalId", path)
    if account is not None and not _ACCOUNT_ID.fullmatch(account):
        raise FixtureError(f"{path}.accountId: expected a 12-digit account ID")
    if kind == "Root":
        if account is None:
            raise FixtureError(f"{path}.accountId: required for Root identity")
        if arn is not None and not re.fullmatch(
            rf"arn:aws(?:-[a-z0-9]+)*:iam::{account}:root", arn
        ):
            raise FixtureError(
                f"{path}.arn: expected the root ARN for the supplied account ID"
            )
    return EventIdentity(kind, account, arn, principal)


def _optional_string(record: JSONObject, key: str, path: str) -> str | None:
    if key in record:
        return expect_nonblank_string(record[key], f"{path}.{key}")
    return None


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
