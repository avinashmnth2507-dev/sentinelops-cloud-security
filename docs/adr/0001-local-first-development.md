# ADR 0001 — Local-first development

## Status

Accepted.

## Context

The project must be usable on an Intel macOS development machine with limited
memory. Routine development must incur zero cloud cost and work with Docker
Desktop stopped.

## Decision

Use Python 3.12 with a `src/` layout and uv for project environments, development
dependencies, and lockfile management. Use synthetic fixtures and local test
doubles as the detection and remediation workflows are introduced. Keep
automatic remediation disabled by default. Require explicit opt-in and an
auditable approval before enabling a cloud change path.

## Consequences

Developers can run the CLI, tests, and static checks with local Python tooling.
The first dependency sync may require network access to the package index.
Local checks cannot establish AWS event delivery, IAM behavior, or cloud
service integration. Those behaviors require separately authorized validation.

Optional durable replay state follows the same local-first model with
standard-library SQLite. [ADR 0002](0002-local-event-ledger.md) records the
storage and transaction decision.

Optional local resource discovery uses a trusted synthetic inventory and a
read-only provider contract. [ADR 0004](0004-mocked-resource-state-discovery.md)
