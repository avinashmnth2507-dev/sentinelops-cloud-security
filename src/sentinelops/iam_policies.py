"""Validate local IAM policy document snapshots for static inspection."""

import json
import math
from dataclasses import dataclass
from enum import StrEnum
from operator import attrgetter
from pathlib import Path

from sentinelops.fixtures import (
    FixtureError,
    JSONObject,
    expect_nonblank_string,
    expect_object,
    load_json_fixture,
    parse_unique_records,
)


class Effect(StrEnum):
    ALLOW = "Allow"
    DENY = "Deny"


@dataclass(frozen=True)
class PolicyStatement:
    effect: Effect
    sid: str | None
    action_key: str
    actions: tuple[str, ...]
    resource_key: str
    resources: tuple[str, ...]
    condition: str | None
    principal: tuple[str, str] | None


@dataclass(frozen=True)
class IAMPolicy:
    policy_id: str
    version: str | None
    document_id: str | None
    statements: tuple[PolicyStatement, ...]


def load_iam_policies(path: Path) -> tuple[IAMPolicy, ...]:
    return parse_iam_policies(load_json_fixture(path))


def parse_iam_policies(raw: object, *, path: str = "$") -> tuple[IAMPolicy, ...]:
    return parse_unique_records(
        raw,
        _parse_policy,
        attrgetter("policy_id"),
        "policy snapshots",
        path=path,
    )


def _parse_policy(raw: object, path: str) -> IAMPolicy:
    snapshot = expect_object(raw, path)
    policy_id = expect_nonblank_string(snapshot.get("PolicyId"), f"{path}.PolicyId")
    document_path = f"{path}.PolicyDocument"
    document = expect_object(snapshot.get("PolicyDocument"), document_path)
    _check_keys(document, {"Version", "Id", "Statement"}, document_path)
    version = None
    if "Version" in document:
        version = expect_nonblank_string(
            document["Version"], f"{document_path}.Version"
        )
        if version not in ("2008-10-17", "2012-10-17"):
            raise FixtureError(f"{document_path}.Version: unsupported policy version")
    document_id = None
    if "Id" in document:
        document_id = expect_nonblank_string(document["Id"], f"{document_path}.Id")

    statement_path = f"{document_path}.Statement"
    raw_statements = document.get("Statement")
    if isinstance(raw_statements, list):
        if not raw_statements:
            raise FixtureError(f"{statement_path}: expected at least one statement")
        statements = tuple(
            _parse_statement(entry, f"{statement_path}[{index}]")
            for index, entry in enumerate(raw_statements)
        )
    else:
        statements = (_parse_statement(raw_statements, statement_path),)
    return IAMPolicy(policy_id, version, document_id, statements)


def _parse_statement(raw: object, path: str) -> PolicyStatement:
    statement = expect_object(raw, path)
    _check_keys(
        statement,
        {
            "Sid",
            "Effect",
            "Action",
            "NotAction",
            "Resource",
            "NotResource",
            "Condition",
            "Principal",
            "NotPrincipal",
        },
        path,
    )
    try:
        effect = Effect(statement.get("Effect"))
    except ValueError as error:
        raise FixtureError(f"{path}.Effect: expected Allow or Deny") from error

    action_key, actions = _parse_terms(statement, "Action", "NotAction", path)
    resource_key, resources = _parse_terms(statement, "Resource", "NotResource", path)
    sid = None
    if "Sid" in statement:
        sid = expect_nonblank_string(statement["Sid"], f"{path}.Sid")
    condition = None
    if "Condition" in statement:
        condition = _parse_condition(statement["Condition"], f"{path}.Condition")

    principal = None
    principal_keys = {"Principal", "NotPrincipal"} & statement.keys()
    if len(principal_keys) > 1:
        raise FixtureError(f"{path}: Principal and NotPrincipal are mutually exclusive")
    if principal_keys:
        key = principal_keys.pop()
        principal = (key, _parse_principal(statement[key], f"{path}.{key}"))
    return PolicyStatement(
        effect, sid, action_key, actions, resource_key, resources, condition, principal
    )


def _check_keys(value: JSONObject, allowed: set[str], path: str) -> None:
    unsupported = value.keys() - allowed
    if unsupported:
        raise FixtureError(
            f"{path}: unsupported fields {', '.join(sorted(unsupported))}"
        )


def _parse_terms(
    statement: JSONObject, positive: str, negative: str, path: str
) -> tuple[str, tuple[str, ...]]:
    if (positive in statement) == (negative in statement):
        raise FixtureError(f"{path}: expected exactly one of {positive} or {negative}")
    key = positive if positive in statement else negative
    return key, _string_terms(statement[key], f"{path}.{key}")


def _string_terms(raw: object, path: str) -> tuple[str, ...]:
    if not isinstance(raw, list):
        return (_term(raw, path),)
    if not raw:
        raise FixtureError(f"{path}: expected at least one value")
    return tuple(
        sorted({_term(value, f"{path}[{index}]") for index, value in enumerate(raw)})
    )


def _term(raw: object, path: str) -> str:
    value = expect_nonblank_string(raw, path)
    if value != value.strip():
        raise FixtureError(f"{path}: unexpected surrounding whitespace")
    return value


def _parse_principal(raw: object, path: str) -> str:
    if raw == "*":
        return "*"
    principals = expect_object(raw, path)
    if not principals:
        raise FixtureError(f"{path}: expected at least one principal type")
    _check_keys(principals, {"AWS", "Federated", "Service", "CanonicalUser"}, path)
    return json.dumps(
        {
            key: _string_terms(value, f"{path}.{key}")
            for key, value in principals.items()
        },
        sort_keys=True,
    )


def _parse_condition(raw: object, path: str) -> str:
    condition = expect_object(raw, path)
    if not condition:
        raise FixtureError(f"{path}: expected at least one condition operator")
    for operator, raw_operands in condition.items():
        operator_path = f"{path}.{operator}"
        expect_nonblank_string(operator, path)
        operands = expect_object(raw_operands, operator_path)
        if not operands:
            raise FixtureError(f"{operator_path}: expected at least one condition key")
        for key, value in operands.items():
            expect_nonblank_string(key, operator_path)
            values = value if isinstance(value, list) else [value]
            if not values or any(not _is_condition_value(item) for item in values):
                raise FixtureError(f"{operator_path}.{key}: expected scalar values")
    return json.dumps(condition, sort_keys=True)


def _is_condition_value(value: object) -> bool:
    if isinstance(value, float):
        return math.isfinite(value)
    return isinstance(value, str | bool | int)
