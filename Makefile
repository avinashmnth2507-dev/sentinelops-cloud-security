.DEFAULT_GOAL := help

UV ?= uv

.PHONY: help setup test lint format-check
help:
	@printf '%s\n' \
		'make setup         Sync the project and dev dependencies from uv.lock' \
		'make test          Run pytest with coverage' \
		'make lint          Run Ruff lint checks' \
		'make format-check  Check Ruff formatting'

setup:
	$(UV) sync --locked

test:
	$(UV) run --locked pytest --cov=sentinelops --cov-report=term-missing

lint:
	$(UV) run --locked ruff check .

format-check:
	$(UV) run --locked ruff format --check .
