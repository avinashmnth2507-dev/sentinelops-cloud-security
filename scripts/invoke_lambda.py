"""Invoke the SentinelOps Lambda handler with local single-event JSON files."""

import argparse
import json
import logging
from pathlib import Path

from sentinelops.events import parse_timestamp
from sentinelops.fixtures import FixtureError, load_json_fixture
from sentinelops.lambda_handler import lambda_handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", nargs="+", type=Path)
    parser.add_argument(
        "--evaluation-time", help="RFC 3339 time for reproducible local snapshot checks"
    )
    args = parser.parse_args()
    evaluation_time = None
    if args.evaluation_time is not None:
        try:
            evaluation_time = parse_timestamp(args.evaluation_time, "--evaluation-time")
        except FixtureError as error:
            parser.error(str(error))
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    for path in args.events:
        result = lambda_handler(
            load_json_fixture(path), None, evaluation_time=evaluation_time
        )
        print(json.dumps(result))


if __name__ == "__main__":
    main()
