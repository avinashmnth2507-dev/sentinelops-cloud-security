"""Shared validation for synthetic CloudTrail-style activity events."""

import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from sentinelops.fixtures import (
    FixtureError,
    JSONObject,
    expect_nonblank_string,
    expect_object,
)

_ACCOUNT_ID = re.compile(r"[0-9]{12}")
REGION_PATTERN = re.compile(r"[a-z]{2}(?:-[a-z]+)+-[0-9]+")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
_AWS_ARN = re.compile(
    r"arn:aws(?:-[a-z0-9]+)*:[a-z0-9-]+:[a-z0-9-]*:(?P<account>[0-9]{12}|):[!-~]+"
)


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILED = "failed"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class EventIdentity:
    identity_type: str | None
    account_id: str | None
    arn: str | None
    principal_id: str | None


def completed_call_outcome(event: JSONObject, path: str) -> tuple[Outcome, str | None]:
    """A completed synthetic API call succeeds when neither error field is present."""
    error_code = optional_string(event, "errorCode", path)
    error_message = optional_string(event, "errorMessage", path)
    outcome = Outcome.FAILED if error_code or error_message else Outcome.SUCCESS
    return outcome, error_code


def validate_account_id(value: str, path: str) -> None:
    if not _ACCOUNT_ID.fullmatch(value):
        raise FixtureError(f"{path}: expected a 12-digit account ID")


def parse_timestamp(value: object, path: str) -> datetime:
    timestamp = expect_nonblank_string(value, path)
    try:
        if not _TIMESTAMP.fullmatch(timestamp):
            raise ValueError
        return datetime.fromisoformat(timestamp)
    except ValueError as error:
        raise FixtureError(f"{path}: expected an RFC 3339 timestamp") from error


def validate_concrete_arn(value: str, account: str | None, path: str) -> None:
    match = _AWS_ARN.fullmatch(value)
    if match is None or "*" in value or "?" in value:
        raise FixtureError(f"{path}: expected a concrete AWS ARN")
    if match["account"] and account and match["account"] != account:
        raise FixtureError(f"{path}: conflicts with accountId")


def parse_identity(raw: object, path: str) -> EventIdentity:
    identity = expect_object(raw, path)
    kind = optional_string(identity, "type", path)
    account = optional_string(identity, "accountId", path)
    arn = optional_string(identity, "arn", path)
    principal = optional_string(identity, "principalId", path)
    if account is not None:
        validate_account_id(account, f"{path}.accountId")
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


def optional_string(record: JSONObject, key: str, path: str) -> str | None:
    if key in record:
        return expect_nonblank_string(record[key], f"{path}.{key}")
    return None
