"""Read and validate shared JSON fixture primitives."""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Never

type JSONObject = dict[str, object]


class FixtureError(ValueError):
    """The fixture could not be parsed as supported resource data."""


def load_json_fixture(path: Path) -> object:
    """Read UTF-8 JSON and reject duplicate keys and nonstandard constants."""
    content = path.read_text(encoding="utf-8")
    try:
        raw = json.loads(
            content,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as error:
        raise FixtureError(
            f"invalid JSON at line {error.lineno}, column {error.colno}: {error.msg}"
        ) from error
    except RecursionError as error:
        raise FixtureError("JSON nesting is too deep") from error
    except FixtureError:
        raise
    except ValueError as error:
        raise FixtureError(f"invalid JSON: {error}") from error
    return raw


def _unique_object(pairs: list[tuple[str, object]]) -> JSONObject:
    result: JSONObject = {}
    for key, value in pairs:
        if key in result:
            raise FixtureError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> Never:
    raise FixtureError(f"invalid JSON constant {value}")


def expect_object(value: object, path: str) -> JSONObject:
    if not isinstance(value, dict):
        raise FixtureError(f"{path}: expected an object")
    return value


def expect_array(value: object, path: str) -> list[object]:
    if not isinstance(value, list):
        raise FixtureError(f"{path}: expected an array")
    return value


def expect_nonblank_string(value: object, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FixtureError(f"{path}: expected a non-empty string")
    return value


def parse_unique_records[RecordT](
    raw: object,
    parse: Callable[[object, str], RecordT],
    identify: Callable[[RecordT], str],
    record_kind: str,
    *,
    path: str = "$",
) -> tuple[RecordT, ...]:
    """Validate an object or array and return unique records in identifier order."""
    if not isinstance(raw, list):
        return (parse(raw, path),)

    records: dict[str, RecordT] = {}
    for index, entry in enumerate(raw):
        entry_path = f"{path}[{index}]"
        record = parse(entry, entry_path)
        identifier = identify(record)
        if records.setdefault(identifier, record) != record:
            raise FixtureError(
                f"{entry_path}: conflicting {record_kind} for {identifier!r}"
            )
    return tuple(records[identifier] for identifier in sorted(records))
