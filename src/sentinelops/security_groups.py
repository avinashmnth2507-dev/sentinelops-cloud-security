"""Load and validate the ingress fields of EC2 security group fixtures."""

import json
import re
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Never

type Network = IPv4Network | IPv6Network
type JSONObject = dict[str, object]

_PROTOCOL_NUMBERS = {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58}


class FixtureError(ValueError):
    """The fixture could not be parsed as supported security group data."""


@dataclass(frozen=True)
class IngressPermission:
    protocol: int
    tcp_ports: tuple[int, int] | None
    networks: tuple[Network, ...]


@dataclass(frozen=True)
class SecurityGroup:
    resource_id: str
    ingress: tuple[IngressPermission, ...]


def load_security_groups(path: Path) -> tuple[SecurityGroup, ...]:
    """Read a UTF-8 JSON fixture and validate it before returning any groups."""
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
    return parse_security_groups(raw)


def _unique_object(pairs: list[tuple[str, object]]) -> JSONObject:
    result: JSONObject = {}
    for key, value in pairs:
        if key in result:
            raise FixtureError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> Never:
    raise FixtureError(f"invalid JSON constant {value}")


def parse_security_groups(raw: object) -> tuple[SecurityGroup, ...]:
    """Normalize a group object, group array, or DescribeSecurityGroups response."""
    if isinstance(raw, dict) and "SecurityGroups" in raw:
        if "GroupId" in raw or "IpPermissions" in raw:
            raise FixtureError("$: ambiguous group object and SecurityGroups response")
        if raw.get("NextToken") is not None:
            raise FixtureError("$.NextToken: use a complete, unpaginated fixture")
        group_path = "$.SecurityGroups"
        entries = _array(raw["SecurityGroups"], group_path)
    elif isinstance(raw, list):
        group_path = "$"
        entries = raw
    elif isinstance(raw, dict):
        return (_parse_group(raw, "$"),)
    else:
        raise FixtureError("$: expected a security group object or array")

    groups: dict[str, list[IngressPermission]] = {}
    for index, entry in enumerate(entries):
        group = _parse_group(entry, f"{group_path}[{index}]")
        groups.setdefault(group.resource_id, []).extend(group.ingress)
    return tuple(
        SecurityGroup(resource_id, tuple(groups[resource_id]))
        for resource_id in sorted(groups)
    )


def _parse_group(raw: object, path: str) -> SecurityGroup:
    group = _object(raw, path)
    resource_id = _nonblank_string(group.get("GroupId"), f"{path}.GroupId")
    permissions_path = f"{path}.IpPermissions"
    permissions = _array(group.get("IpPermissions"), permissions_path)
    return SecurityGroup(
        resource_id,
        tuple(
            _parse_permission(permission, f"{permissions_path}[{index}]")
            for index, permission in enumerate(permissions)
        ),
    )


def _parse_permission(raw: object, path: str) -> IngressPermission:
    permission = _object(raw, path)
    protocol = _protocol(permission.get("IpProtocol"), f"{path}.IpProtocol")
    tcp_ports = _parse_ports(permission, protocol, path)

    networks = []
    has_source = False
    for field, key, version in (
        ("IpRanges", "CidrIp", 4),
        ("Ipv6Ranges", "CidrIpv6", 6),
        ("PrefixListIds", "PrefixListId", None),
        ("UserIdGroupPairs", "GroupId", None),
    ):
        field_path = f"{path}.{field}"
        for index, entry in enumerate(_array(permission.get(field, []), field_path)):
            entry_path = f"{field_path}[{index}]"
            source = _object(entry, entry_path)
            if version is None:
                id_field = (
                    "GroupName"
                    if field == "UserIdGroupPairs" and "GroupId" not in source
                    else key
                )
                _nonblank_string(source.get(id_field), f"{entry_path}.{id_field}")
            else:
                networks.append(
                    _network(source.get(key), version, f"{entry_path}.{key}")
                )
            has_source = True
    if not has_source:
        raise FixtureError(f"{path}: ingress permission requires at least one source")
    return IngressPermission(protocol, tcp_ports, tuple(networks))


def _protocol(value: object, path: str) -> int:
    if isinstance(value, str):
        name = value.lower()
        if name in _PROTOCOL_NUMBERS:
            return _PROTOCOL_NUMBERS[name]
        if re.fullmatch(r"-1|[0-9]{1,3}", value):
            value = int(value)
    if type(value) is int and -1 <= value <= 255:
        return value
    raise FixtureError(
        f"{path}: expected a supported protocol name or number (-1 to 255)"
    )


def _parse_ports(
    permission: JSONObject, protocol: int, path: str
) -> tuple[int, int] | None:
    if protocol in (6, 17):
        start = _integer(permission.get("FromPort"), 0, 65535, f"{path}.FromPort")
        end = _integer(permission.get("ToPort"), 0, 65535, f"{path}.ToPort")
        if start > end:
            raise FixtureError(f"{path}: FromPort must be less than or equal to ToPort")
        return (start, end) if protocol == 6 else None

    if protocol in (1, 58):
        if (
            protocol == 58
            and "FromPort" not in permission
            and "ToPort" not in permission
        ):
            return None
        icmp_type = _integer(permission.get("FromPort"), -1, 255, f"{path}.FromPort")
        icmp_code = _integer(permission.get("ToPort"), -1, 255, f"{path}.ToPort")
        if icmp_type == -1 and icmp_code != -1:
            raise FixtureError(f"{path}: an all-types ICMP rule requires ToPort -1")
    else:
        for field in ("FromPort", "ToPort"):
            if field in permission:
                _integer(permission[field], -1, 65535, f"{path}.{field}")
    return None


def _network(value: object, version: int, path: str) -> Network:
    cidr = _nonblank_string(value, path)
    if not re.fullmatch(r"[^%/]+/[0-9]{1,3}", cidr):
        raise FixtureError(f"{path}: expected a CIDR with a numeric prefix length")
    try:
        network = ip_network(cidr, strict=False)
    except ValueError as error:
        raise FixtureError(f"{path}: invalid CIDR {cidr!r}") from error
    if network.version != version:
        raise FixtureError(f"{path}: expected an IPv{version} CIDR")
    return network


def _object(value: object, path: str) -> JSONObject:
    if not isinstance(value, dict):
        raise FixtureError(f"{path}: expected an object")
    return value


def _array(value: object, path: str) -> list[object]:
    if not isinstance(value, list):
        raise FixtureError(f"{path}: expected an array")
    return value


def _nonblank_string(value: object, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FixtureError(f"{path}: expected a non-empty string")
    return value


def _integer(value: object, minimum: int, maximum: int, path: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise FixtureError(f"{path}: expected an integer from {minimum} to {maximum}")
    return value
