# SentinelOps

SentinelOps is a local-first project for AWS misconfiguration detection, policy
evaluation, controlled remediation, and security audit trails.

## Implemented

- Installable Python 3.12 package and CLI with help and version commands.
- uv-managed development dependencies, pytest smoke tests, and Ruff checks.
- Local development and architecture documentation.

## Planned

- Normalize AWS configuration change events and evaluate versioned policies.
- Record findings and remediation decisions for review and audit.
- Support narrowly scoped remediation with explicit approval and verification.

The planned remediation workflow defaults to disabled. The current CLI performs
no cloud operations and requires no AWS account, credentials, Docker, or Terraform.

## Local development

Install Python 3.12 and uv, then run the following from the repository root.
The first sync may need package index access to download dependencies. uv keeps
the virtual environment in `.venv` and its cache in `.uv-cache`.

```sh
make setup
uv run --locked sentinelops --help
uv run --locked python -m sentinelops --version
make test
make lint
make format-check
```

See the [architecture overview](docs/architecture/overview.md), the
[local-first decision record](docs/adr/0001-local-first-development.md), and
the [contribution guide](CONTRIBUTING.md).
