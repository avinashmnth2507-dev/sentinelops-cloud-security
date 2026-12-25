"""Strict version 1 inventory for synthetic resource discovery."""

from dataclasses import dataclass
from pathlib import Path

from sentinelops.events import REGION_PATTERN, parse_timestamp, validate_account_id
from sentinelops.fixtures import (
    FixtureError,
    JSONObject,
    expect_array,
    expect_nonblank_string,
    expect_object,
    load_json_fixture,
)
from sentinelops.resource_discovery import (
    LookupFailure,
    ResourceKey,
    ResourceSnapshot,
    ResourceType,
    valid_resource_id,
)
from sentinelops.s3_buckets import PublicAccessBlockSetting, S3Bucket, parse_s3_buckets
from sentinelops.security_groups import SecurityGroup, parse_security_groups

_SIMULATED_FAILURES = {LookupFailure.ACCESS_DENIED, LookupFailure.PROVIDER_ERROR}
_SCOPE_FIELDS = {"account_id", "region", "resource_type", "resource_id"}


@dataclass(frozen=True)
class FixtureSnapshotProvider:
    """Only read the configured local inventory when discovery is requested."""

    path: Path

    def lookup(self, key: ResourceKey) -> ResourceSnapshot | LookupFailure:
        try:
            inventory = _parse_inventory(load_json_fixture(self.path))
        except (FixtureError, UnicodeError):
            return LookupFailure.INVALID
        except PermissionError:
            return LookupFailure.ACCESS_DENIED
        except (OSError, ValueError):
            return LookupFailure.PROVIDER_ERROR

        if key in inventory:
            return inventory[key]
        if any(
            candidate.resource_type == key.resource_type
            and candidate.resource_id == key.resource_id
            for candidate in inventory
        ):
            return LookupFailure.SCOPE_MISMATCH
        return LookupFailure.MISSING


def _parse_inventory(
    raw: object,
) -> dict[ResourceKey, ResourceSnapshot | LookupFailure]:
    root = _fields(raw, {"schema_version", "snapshots"}, "$")
    version = root.get("schema_version")
    if type(version) is not int or version != 1:
        raise FixtureError("$.schema_version: expected integer 1")

    inventory: dict[ResourceKey, ResourceSnapshot | LookupFailure] = {}
    bucket_names: set[str] = set()
    for index, raw_entry in enumerate(
        expect_array(root.get("snapshots"), "$.snapshots")
    ):
        path = f"$.snapshots[{index}]"
        entry = expect_object(raw_entry, path)
        key = _parse_key(entry, path)
        if key in inventory:
            raise FixtureError(f"{path}: duplicate resource key")
        if key.resource_type is ResourceType.S3_BUCKET:
            if key.resource_id in bucket_names:
                raise FixtureError(f"{path}: bucket name already assigned a scope")
            bucket_names.add(key.resource_id)

        if "failure" in entry:
            _fields(entry, {*_SCOPE_FIELDS, "failure"}, path)
            failure = entry["failure"]
            if not isinstance(failure, str) or failure not in _SIMULATED_FAILURES:
                raise FixtureError(f"{path}.failure: unsupported simulated failure")
            inventory[key] = LookupFailure(failure)
            continue

        _fields(entry, {*_SCOPE_FIELDS, "captured_at", "configuration"}, path)
        captured = parse_timestamp(entry.get("captured_at"), f"{path}.captured_at")
        resource = _parse_resource(
            key.resource_type, entry.get("configuration"), f"{path}.configuration"
        )
        if resource.resource_id != key.resource_id:
            raise FixtureError(f"{path}.configuration: conflicts with resource_id")
        inventory[key] = ResourceSnapshot(key, captured, resource)
    return inventory


def _parse_key(entry: JSONObject, path: str) -> ResourceKey:
    account = expect_nonblank_string(entry.get("account_id"), f"{path}.account_id")
    validate_account_id(account, f"{path}.account_id")
    region = expect_nonblank_string(entry.get("region"), f"{path}.region")
    if not REGION_PATTERN.fullmatch(region):
        raise FixtureError(f"{path}.region: expected an AWS Region identifier")
    try:
        kind = ResourceType(entry.get("resource_type"))
    except ValueError as error:
        raise FixtureError(
            f"{path}.resource_type: unsupported resource type"
        ) from error
    identifier = expect_nonblank_string(entry.get("resource_id"), f"{path}.resource_id")
    if not valid_resource_id(kind, identifier):
        raise FixtureError(f"{path}.resource_id: invalid resource identifier")
    return ResourceKey(account, region, kind, identifier)


def _parse_resource(
    kind: ResourceType, raw: object, path: str
) -> SecurityGroup | S3Bucket:
    if kind is ResourceType.SECURITY_GROUP:
        group = _fields(raw, {"GroupId", "IpPermissions"}, path)
        for index, raw_permission in enumerate(
            expect_array(group.get("IpPermissions"), f"{path}.IpPermissions")
        ):
            permission_path = f"{path}.IpPermissions[{index}]"
            sources = {
                "IpRanges": {"CidrIp"},
                "Ipv6Ranges": {"CidrIpv6"},
                "PrefixListIds": {"PrefixListId"},
                "UserIdGroupPairs": {"GroupId", "GroupName"},
            }
            permission = _fields(
                raw_permission,
                {"IpProtocol", "FromPort", "ToPort", *sources},
                permission_path,
            )
            for field, allowed in sources.items():
                field_path = f"{permission_path}.{field}"
                for offset, source in enumerate(
                    expect_array(permission.get(field, []), field_path)
                ):
                    source_path = f"{field_path}[{offset}]"
                    if len(_fields(source, allowed, source_path)) != 1:
                        raise FixtureError(
                            f"{source_path}: expected one source identifier"
                        )
        return parse_security_groups(group, path=path)[0]

    block_key = "PublicAccessBlockConfiguration"
    bucket = _fields(raw, {"BucketName", "PolicyStatus", block_key, "Versioning"}, path)
    _fields(bucket.get("PolicyStatus"), {"IsPublic"}, f"{path}.PolicyStatus")
    if bucket.get(block_key) is not None:
        _fields(bucket[block_key], set(PublicAccessBlockSetting), f"{path}.{block_key}")
    _fields(bucket.get("Versioning"), {"Status"}, f"{path}.Versioning")
    return parse_s3_buckets(bucket, path=path)[0]


def _fields(raw: object, allowed: set[str], path: str) -> JSONObject:
    obj = expect_object(raw, path)
    if obj.keys() - allowed:
        raise FixtureError(f"{path}: unexpected field")
    return obj
