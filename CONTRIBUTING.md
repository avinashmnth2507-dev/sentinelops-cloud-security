# Contributing

Use Python 3.12 and uv. Run `make setup` to sync the local environment from the
lockfile and run `make test`, `make lint`, and `make format-check` before opening
a pull request. Use `uv run ruff format .` to format Python files.

Keep dependency changes in `pyproject.toml` and include the corresponding
`uv.lock` update. Add focused tests when behavior changes. Put unit tests in
`tests/unit/` and local integration tests in `tests/integration/`. Keep event
fixtures synthetic and omit credentials, account data, and private logs from
commits.
