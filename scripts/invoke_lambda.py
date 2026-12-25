"""Invoke the SentinelOps Lambda handler with local single-event JSON files."""

import argparse
import json
import logging
from pathlib import Path

from sentinelops.fixtures import load_json_fixture
from sentinelops.lambda_handler import lambda_handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", nargs="+", type=Path)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    for path in args.events:
        print(json.dumps(lambda_handler(load_json_fixture(path), None)))


if __name__ == "__main__":
    main()
