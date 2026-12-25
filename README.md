# SentinelOps

SentinelOps scans local AWS EC2 security group JSON fixtures for unrestricted
ingress. The scanner runs with Python 3.12 and standard-library dependencies.
It performs detection only and requires no AWS account, credentials, or
container runtime.

## Implemented

- Installable Python 3.12 package and CLI with help and version commands.
- Deterministic JSON findings for four ingress policies.
- Synthetic fixtures, pytest policy and CLI tests, and Ruff checks.

## Scan a fixture

```sh
make setup
uv run --locked sentinelops scan --input examples/security-groups/compliant.json
uv run --locked sentinelops scan --input examples/security-groups/noncompliant.json
```

The compliant fixture prints `[]`. The noncompliant fixture produces one
finding for each implemented policy. Successful scans write a JSON array to
stdout. Each finding contains `policy_id`, `severity`, `resource_id`,
`description`, `evidence`, and `recommended_action`.

| Exit code | Meaning |
| --- | --- |
| `0` | Scan completed with zero findings. Help and version also exit with `0`. |
| `1` | Scan completed with one or more findings. |
| `2` | Invalid command usage, unreadable file, or invalid or incomplete fixture. Errors go to stderr and produce no findings output. |

## Policies and scope

| Policy | Severity | Matches unrestricted ingress from |
| --- | --- | --- |
| NET-001 | HIGH | IPv4 on TCP port 22 (SSH) |
| NET-002 | HIGH | IPv4 on TCP port 3389 (RDP) |
| NET-003 | CRITICAL | IPv4 or IPv6 on all IP protocols |
| NET-004 | HIGH | IPv6 on TCP port 22, port 3389, or both |

The initial definition of unrestricted access is exactly the canonical CIDRs
`0.0.0.0/0` and `::/0`. The scanner validates CIDRs with Python's
`ipaddress` module and normalizes host bits before matching. TCP ranges use
inclusive bounds and accept `tcp` (case-insensitive), `"6"`, and `6`.
The scanner does not combine CIDR blocks or inspect narrower public ranges,
resolve referenced security groups or prefix lists, or establish effective
network reachability. Egress and non-EC2 services are outside the scan scope.

Pass a UTF-8 JSON file containing one security group, an array of security
groups, or a complete EC2 response object with a `SecurityGroups` array. Each
group needs `GroupId` and `IpPermissions`. Use an empty `IpPermissions`
array for a group with no ingress. See the architecture overview for the
validation and output details.

## Local development

Install Python 3.12 and uv, then run the following from the repository root.
The first sync may need package index access to download dependencies. uv keeps
the virtual environment in `.venv` and its cache in `.uv-cache`.

```sh
make setup
uv run --locked sentinelops --help
uv run --locked sentinelops scan --help
uv run --locked python -m sentinelops --version
make test
make lint
make format-check
```

See the [architecture overview](docs/architecture/overview.md), the
[local-first decision record](docs/adr/0001-local-first-development.md), and
the [contribution guide](CONTRIBUTING.md).
