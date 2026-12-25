# Security policy

## Reporting a vulnerability

Report vulnerabilities privately to a repository maintainer. Use the hosting
provider's private vulnerability reporting feature if enabled, or ask a
maintainer for a private channel before sharing details. Include the affected
version or commit, impact, and enough detail to reproduce the issue. Remove
credentials, customer identifiers, and private event payloads from reports.

## Development defaults

Keep credentials, private logs, and live event payloads out of the repository.
Use synthetic fixtures in local tests. The planned remediation workflow defaults
to disabled. The current release accepts no AWS credentials and has no cloud
write path.
