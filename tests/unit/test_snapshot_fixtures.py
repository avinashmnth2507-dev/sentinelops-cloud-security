"""Check inventory trust, validation, and scoped fixture lookup."""

import errno
import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest

from sentinelops.resource_discovery import (
    LookupFailure,
    ResourceKey,
    ResourceSnapshot,
    ResourceType,
)
from sentinelops.snapshot_fixtures import FixtureSnapshotProvider

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"
INVENTORY = EXAMPLES / "resource-snapshots/inventory.json"
GROUP = ResourceKey(
    "111122223333", "us-east-1", ResourceType.SECURITY_GROUP, "sg-0123456789abcdef0"
)
BUCKET = ResourceKey(
    GROUP.account_id,
    GROUP.region,
    ResourceType.S3_BUCKET,
    "sentinelops-example-audit-archive",
)


@pytest.fixture
def inventory() -> dict:
    return json.loads(INVENTORY.read_text(encoding="utf-8"))


@pytest.fixture
def write_provider(tmp_path: Path):
    def write(data: object) -> FixtureSnapshotProvider:
        path = tmp_path / "trusted-inventory.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return FixtureSnapshotProvider(path)

    return write


def test_exact_scope_and_resource_type() -> None:
    provider = FixtureSnapshotProvider(INVENTORY)
    for key in (GROUP, BUCKET):
        snapshot = provider.lookup(key)
        assert isinstance(snapshot, ResourceSnapshot)
        assert snapshot.key == key
        assert snapshot.configuration.resource_id == key.resource_id
        assert (
            provider.lookup(replace(key, account_id="444455556666"))
            is LookupFailure.SCOPE_MISMATCH
        )
        assert (
            provider.lookup(replace(key, region="us-west-2"))
            is LookupFailure.SCOPE_MISMATCH
        )
    assert (
        provider.lookup(replace(GROUP, resource_type=ResourceType.S3_BUCKET))
        is LookupFailure.MISSING
    )
    assert (
        provider.lookup(replace(BUCKET, resource_id="sentinelops-unknown"))
        is LookupFailure.MISSING
    )


def test_same_group_id_can_have_two_scoped_configurations(
    inventory, write_provider
) -> None:
    extra = deepcopy(inventory["snapshots"][0])
    extra["account_id"] = "444455556666"
    extra["configuration"]["IpPermissions"] = []
    inventory["snapshots"].append(extra)
    provider = write_provider(inventory)
    local = provider.lookup(GROUP)
    alternate = provider.lookup(replace(GROUP, account_id=extra["account_id"]))
    assert isinstance(local, ResourceSnapshot)
    assert isinstance(alternate, ResourceSnapshot)
    assert local.configuration.ingress
    assert not alternate.configuration.ingress


@pytest.mark.parametrize(
    "changes",
    [
        {"schema_version": True},
        {"schema_version": 2},
        {"snapshots": {}},
        {"unrecognized": []},
    ],
)
def test_invalid_inventory_envelope(inventory, write_provider, changes) -> None:
    provider = write_provider({**inventory, **changes})
    assert provider.lookup(GROUP) is LookupFailure.INVALID


@pytest.mark.parametrize(
    ("index", "changes"),
    [
        (0, {"account_id": "1111"}),
        (0, {"region": "US-EAST-1"}),
        (0, {"resource_type": "iam_policy"}),
        (0, {"resource_id": "../sg-0123456789abcdef0"}),
        (0, {"resource_id": "sg-0123456789abcdef9"}),
        (0, {"captured_at": "2026-04-05T15:00:00"}),
        (0, {"configuration": {"SecurityGroups": []}}),
        (
            0,
            {
                "configuration": {
                    "GroupId": GROUP.resource_id,
                    "IpPermissions": [],
                    "OwnerId": "444455556666",
                }
            },
        ),
        (
            0,
            {
                "configuration": {
                    "GroupId": GROUP.resource_id,
                    "IpPermissions": [
                        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "bad"}]}
                    ],
                }
            },
        ),
        (
            0,
            {
                "configuration": {
                    "GroupId": GROUP.resource_id,
                    "IpPermissions": [
                        {"IpProtocol": "-1", "IpRanges": [{"Unexpected": "0.0.0.0/0"}]}
                    ],
                }
            },
        ),
        (
            0,
            {
                "configuration": {
                    "GroupId": GROUP.resource_id,
                    "IpPermissions": [
                        {
                            "IpProtocol": "-1",
                            "UserIdGroupPairs": [
                                {
                                    "GroupId": "sg-0123456789abcdef9",
                                    "GroupName": "ambiguous",
                                }
                            ],
                        }
                    ],
                }
            },
        ),
        (3, {"resource_id": "sentinelops-wrong-bucket"}),
        (
            3,
            {
                "configuration": {
                    "BucketName": BUCKET.resource_id,
                    "PolicyStatus": {"IsPublic": False},
                    "Versioning": {"Status": "Enabled"},
                }
            },
        ),
        (7, {"failure": "missing_snapshot"}),
        (7, {"captured_at": "2026-04-05T15:00:00Z"}),
    ],
)
def test_rejects_any_invalid_entry_even_when_other_entries_match(
    inventory, write_provider, index, changes
) -> None:
    inventory["snapshots"][index].update(changes)
    assert write_provider(inventory).lookup(GROUP) is LookupFailure.INVALID


@pytest.mark.parametrize(("index", "changes"), [(0, {}), (3, {"region": "us-west-1"})])
def test_duplicate_keys_and_inconsistent_bucket_ownership(
    inventory, write_provider, index, changes
) -> None:
    inventory["snapshots"].append({**inventory["snapshots"][index], **changes})
    assert write_provider(inventory).lookup(GROUP) is LookupFailure.INVALID


@pytest.mark.parametrize(
    "content",
    [b"{", b"\xff", b'{"schema_version":1,"schema_version":1,"snapshots":[]}'],
)
def test_bad_fixture_content(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "broken.json"
    path.write_bytes(content)
    assert FixtureSnapshotProvider(path).lookup(GROUP) is LookupFailure.INVALID


def test_inventory_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    provider = FixtureSnapshotProvider(tmp_path / "missing.json")
    assert provider.lookup(GROUP) is LookupFailure.PROVIDER_ERROR

    def deny(*args, **kwargs):
        raise PermissionError(errno.EACCES, "cannot read fixture")

    monkeypatch.setattr(Path, "read_text", deny)
    assert provider.lookup(GROUP) is LookupFailure.ACCESS_DENIED
