"""Policy matching and fixture validation for the EC2 network detector."""

from ipaddress import IPv4Network, IPv6Network
from pathlib import Path
from unittest.mock import Mock

import pytest

from sentinelops import security_groups
from sentinelops.detectors.network import IngressEvidence, NetworkDetector
from sentinelops.findings import Severity
from sentinelops.security_groups import (
    FixtureError,
    load_security_groups,
    parse_security_groups,
)

PUBLIC_V4 = {"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
PUBLIC_V6 = {"Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
DUAL_STACK = PUBLIC_V4 | PUBLIC_V6


def group(*ingress: dict[str, object]) -> dict[str, object]:
    return {"GroupId": "sg-test", "IpPermissions": list(ingress)}


def tcp(start: int, end: int, **sources: object) -> dict[str, object]:
    return {"IpProtocol": "tcp", "FromPort": start, "ToPort": end, **sources}


@pytest.mark.parametrize("protocol", ["tcp", "TCP", "TcP", "6", 6])
@pytest.mark.parametrize(
    ("start", "end", "expected"),
    [
        (22, 22, {"NET-001": (22,), "NET-004": (22,)}),
        (3389, 3389, {"NET-002": (3389,), "NET-004": (3389,)}),
        (22, 3389, {"NET-001": (22,), "NET-002": (3389,), "NET-004": (22, 3389)}),
        (0, 22, {"NET-001": (22,), "NET-004": (22,)}),
        (3389, 65535, {"NET-002": (3389,), "NET-004": (3389,)}),
        (23, 3388, {}),
        (0, 21, {}),
        (3390, 65535, {}),
    ],
)
def test_tcp_name_number_and_inclusive_port_boundaries(
    protocol: str | int, start: int, end: int, expected: dict[str, tuple[int, ...]]
) -> None:
    rule = tcp(start, end, **DUAL_STACK) | {"IpProtocol": protocol}
    (resource,) = parse_security_groups(group(rule))
    findings = NetworkDetector().detect(resource)
    assert {
        finding.policy_id: finding.evidence[0].ports for finding in findings
    } == expected
    for finding in findings:
        assert finding.severity is Severity.HIGH
        assert finding.resource_id == "sg-test"
        expected_cidr = "::/0" if finding.policy_id == "NET-004" else "0.0.0.0/0"
        assert finding.evidence == (
            IngressEvidence(expected_cidr, "tcp", expected[finding.policy_id]),
        )


@pytest.mark.parametrize(
    ("protocol", "sources", "other_policies", "cidrs"),
    [
        ("-1", PUBLIC_V4, ["NET-004"], ["0.0.0.0/0"]),
        (-1, PUBLIC_V6, ["NET-001", "NET-002"], ["::/0"]),
        ("-1", DUAL_STACK, [], ["0.0.0.0/0", "::/0"]),
    ],
)
def test_all_protocol_evidence_and_address_family_suppression(
    protocol: str | int,
    sources: dict[str, object],
    other_policies: list[str],
    cidrs: list[str],
) -> None:
    unrestricted = {"IpProtocol": protocol, "FromPort": -1, "ToPort": 22, **sources}
    (resource,) = parse_security_groups(
        group(tcp(22, 3389, **DUAL_STACK), unrestricted, unrestricted)
    )
    findings = NetworkDetector().detect(resource)
    assert [item.policy_id for item in findings] == sorted([*other_policies, "NET-003"])
    finding = next(item for item in findings if item.policy_id == "NET-003")
    assert finding.severity is Severity.CRITICAL
    assert finding.evidence == tuple(
        IngressEvidence(cidr, "-1", None) for cidr in cidrs
    )


@pytest.mark.parametrize(
    "rules",
    [
        [],
        [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}],
        [tcp(22, 3389, IpRanges=[{"CidrIp": "198.51.100.7/32"}])],
        [tcp(22, 3389, Ipv6Ranges=[{"CidrIpv6": "2001:db8::1/128"}])],
        [tcp(22, 3389, IpRanges=[{"CidrIp": "0.0.0.0/1"}, {"CidrIp": "128.0.0.0/1"}])],
        [tcp(22, 3389, Ipv6Ranges=[{"CidrIpv6": "::/1"}, {"CidrIpv6": "8000::/1"}])],
        [tcp(22, 22, UserIdGroupPairs=[{"GroupId": "sg-source"}])],
        [
            tcp(
                22,
                22,
                UserIdGroupPairs=[{"GroupName": "default"}, {"GroupId": "sg-source"}],
            )
        ],
        [tcp(3389, 3389, PrefixListIds=[{"PrefixListId": "pl-source"}])],
        [tcp(22, 3389, **DUAL_STACK) | {"IpProtocol": "udp"}],
        [tcp(22, 3389, **DUAL_STACK) | {"IpProtocol": "17"}],
        [{"IpProtocol": "icmp", "FromPort": 8, "ToPort": 0, **PUBLIC_V4}],
        [{"IpProtocol": 1, "FromPort": -1, "ToPort": -1, **PUBLIC_V4}],
        [{"IpProtocol": "icmpv6", **PUBLIC_V6}],
        [{"IpProtocol": "58", "FromPort": 128, "ToPort": 0, **PUBLIC_V6}],
        [{"IpProtocol": 47, **DUAL_STACK}],
        [{"IpProtocol": "0", **DUAL_STACK}],
        [{"IpProtocol": 255, **DUAL_STACK}],
    ],
)
def test_no_in_scope_exposure(rules: list[dict[str, object]]) -> None:
    (resource,) = parse_security_groups(
        group(*rules) | {"IpPermissionsEgress": [{"IpProtocol": "-1", **DUAL_STACK}]}
    )
    assert NetworkDetector().detect(resource) == ()


def test_cidrs_are_canonicalized_and_findings_are_deduplicated() -> None:
    wide = tcp(
        20,
        3400,
        IpRanges=[
            {"CidrIp": "10.0.0.0/8"},
            {"CidrIp": "198.51.100.9/0"},
            *PUBLIC_V4["IpRanges"],
        ],
        Ipv6Ranges=[{"CidrIpv6": "0:0:0:0:0:0:0:0/0"}, {"CidrIpv6": "2001:db8::1/0"}],
    )
    narrow = tcp(22, 22, **DUAL_STACK) | {"IpProtocol": 6}
    (resource,) = parse_security_groups([group(wide, narrow), group(narrow, wide)])
    assert set(resource.ingress[0].networks) == {
        IPv4Network("10.0.0.0/8"),
        IPv4Network("0.0.0.0/0"),
        IPv6Network("::/0"),
    }
    detector = NetworkDetector()
    findings = detector.detect(resource)
    assert [item.policy_id for item in findings] == ["NET-001", "NET-002", "NET-004"]
    assert findings[-1].evidence == (IngressEvidence("::/0", "tcp", (22, 3389)),)
    (reordered,) = parse_security_groups(group(narrow, wide))
    assert detector.detect(reordered) == findings


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (None, "expected a security group object or array"),
        ({"SecurityGroups": {}}, "$.SecurityGroups"),
        ({"SecurityGroups": [], "GroupId": "sg-test"}, "ambiguous"),
        ({"SecurityGroups": [], "NextToken": "more"}, "$.NextToken"),
        ({"SecurityGroups": [False]}, "$.SecurityGroups[0]"),
        ({"GroupId": ""}, "$.GroupId"),
        ({"GroupId": 1, "IpPermissions": []}, "$.GroupId"),
        ({"GroupId": "sg-test"}, "$.IpPermissions"),
        ({"GroupId": "sg-test", "IpPermissions": None}, "$.IpPermissions"),
        ([{"GroupId": "sg-test", "IpPermissions": {}}], "$[0].IpPermissions"),
        ({"GroupId": "sg-test", "IpPermissions": [None]}, "$.IpPermissions[0]"),
    ],
)
def test_malformed_group_structure(raw: object, message: str) -> None:
    with pytest.raises(FixtureError) as error:
        parse_security_groups(raw)
    assert message in str(error.value)


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"IpProtocol": None}, ".IpProtocol"),
        ({"IpProtocol": ""}, ".IpProtocol"),
        ({"IpProtocol": True}, ".IpProtocol"),
        ({"IpProtocol": 6.0}, ".IpProtocol"),
        ({"IpProtocol": "6.0"}, ".IpProtocol"),
        ({"IpProtocol": -2}, ".IpProtocol"),
        ({"IpProtocol": "256"}, ".IpProtocol"),
        ({"IpProtocol": "unknown"}, ".IpProtocol"),
        ({"FromPort": None}, ".FromPort"),
        ({"FromPort": True}, ".FromPort"),
        ({"FromPort": "22"}, ".FromPort"),
        ({"FromPort": -1}, ".FromPort"),
        ({"ToPort": 65536}, ".ToPort"),
        ({"ToPort": 21}, "less than or equal"),
        ({"IpProtocol": "udp", "ToPort": None}, ".ToPort"),
        ({"IpProtocol": "icmp", "FromPort": -1}, "all-types ICMP"),
        ({"IpProtocol": "icmpv6", "ToPort": 256}, ".ToPort"),
        ({"IpProtocol": "-1", "FromPort": False}, ".FromPort"),
        ({"IpRanges": []}, "at least one source"),
        ({"IpRanges": None}, ".IpRanges"),
        ({"Ipv6Ranges": {}}, ".Ipv6Ranges"),
        ({"IpRanges": ["0.0.0.0/0"]}, ".IpRanges[0]"),
        ({"IpRanges": [{"CidrIp": 0}]}, ".CidrIp"),
        ({"IpRanges": [{"CidrIpv6": "::/0"}]}, ".CidrIp"),
        ({"IpRanges": [{"CidrIp": "0.0.0.0"}]}, "numeric prefix"),
        ({"IpRanges": [{"CidrIp": "0.0.0.0/0.0.0.0"}]}, "numeric prefix"),
        ({"IpRanges": [{"CidrIp": "999.0.0.0/0"}]}, "invalid CIDR"),
        ({"IpRanges": [{"CidrIp": "0.0.0.0/33"}]}, "invalid CIDR"),
        ({"IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "::/0"}]}, "IPv4 CIDR"),
        ({"Ipv6Ranges": [{"CidrIpv6": "0.0.0.0/0"}]}, "IPv6 CIDR"),
        ({"Ipv6Ranges": [{"CidrIpv6": "::/129"}]}, "invalid CIDR"),
        ({"Ipv6Ranges": [{"CidrIpv6": "fe80::1%eth0/64"}]}, "numeric prefix"),
        ({"PrefixListIds": [{"PrefixListId": ""}]}, ".PrefixListId"),
        ({"UserIdGroupPairs": [{}]}, ".GroupName"),
    ],
)
def test_malformed_ingress_is_rejected(fields: dict[str, object], message: str) -> None:
    default = tcp(22, 22, **PUBLIC_V4)
    with pytest.raises(FixtureError) as error:
        parse_security_groups(group(default, default | fields))
    assert "$.IpPermissions[1]" in str(error.value)
    assert message in str(error.value)


def test_missing_required_tcp_port_is_rejected() -> None:
    rule = {"IpProtocol": "6", "ToPort": 22, **PUBLIC_V4}
    with pytest.raises(FixtureError, match=r"\.FromPort"):
        parse_security_groups(group(rule))


def test_json_decoder_nesting_error_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "fixture.json"
    path.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(security_groups.json, "loads", Mock(side_effect=RecursionError))
    with pytest.raises(FixtureError, match="JSON nesting is too deep"):
        load_security_groups(path)
