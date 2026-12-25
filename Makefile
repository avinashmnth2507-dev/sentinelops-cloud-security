.DEFAULT_GOAL := help

UV ?= uv

.PHONY: help setup test lint format-check diff-check evidence
help:
	@printf '%s\n' \
		'make setup         Sync the project and dev dependencies from uv.lock' \
		'make test          Run pytest with statement and branch coverage' \
		'make lint          Run Ruff lint checks' \
		'make format-check  Check Ruff formatting' \
		'make diff-check    Check the Git diff for whitespace errors' \
		'make evidence      Run all quality gates and report their results'

setup:
	$(UV) sync --locked

test:
	$(UV) run --offline --locked pytest -q --cov=sentinelops --cov-branch --cov-report=term

lint:
	$(UV) run --offline --locked ruff check .

format-check:
	$(UV) run --offline --locked ruff format --check .

diff-check:
	git diff --check HEAD
	@printf '%s\n' 'Git diff whitespace check passed'

evidence:
	$(MAKE) --no-print-directory -k test lint format-check diff-check
