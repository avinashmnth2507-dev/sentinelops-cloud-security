"""S3 policy matching and fixture validation."""

import pytest

from sentinelops.detectors.s3 import S3Detector, S3Evidence
from sentinelops.findings import Severity
from sentinelops.fixtures import FixtureError
from sentinelops.s3_buckets import parse_s3_buckets

BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def bucket(**fields: object) -> dict[str, object]:
    return {
        "BucketName": "example-archive",
        "PolicyStatus": {"IsPublic": False},
        "PublicAccessBlockConfiguration": BLOCK,
        "Versioning": {"Status": "Enabled"},
        **fields,
    }


@pytest.mark.parametrize(
    ("is_public", "versioning", "expected"),
    [
        (False, "Enabled", []),
        (True, "Enabled", ["S3-001"]),
        (False, "Suspended", ["S3-003"]),
        (False, "Unversioned", ["S3-003"]),
        (True, "Suspended", ["S3-001", "S3-003"]),
    ],
)
def test_policy_status_and_versioning(
    is_public: bool, versioning: str, expected: list[str]
) -> None:
    (resource,) = parse_s3_buckets(
        bucket(PolicyStatus={"IsPublic": is_public}, Versioning={"Status": versioning})
    )
    findings = S3Detector().detect(resource)
    assert [finding.policy_id for finding in findings] == expected
    expected_details = {
        "S3-001": (Severity.CRITICAL, S3Evidence("PolicyStatus.IsPublic", True)),
        "S3-003": (Severity.MEDIUM, S3Evidence("Versioning.Status", versioning)),
    }
    for finding in findings:
        severity, evidence = expected_details[finding.policy_id]
        assert finding.resource_id == "example-archive"
        assert finding.severity is severity
        assert finding.evidence == (evidence,)


@pytest.mark.parametrize(
    "disabled",
    [
        ("BlockPublicAcls",),
        ("IgnorePublicAcls",),
        ("BlockPublicPolicy",),
        ("RestrictPublicBuckets",),
        ("IgnorePublicAcls", "RestrictPublicBuckets"),
        tuple(BLOCK),
        None,
    ],
)
def test_block_public_access_reports_exact_evidence(
    disabled: tuple[str, ...] | None,
) -> None:
    block = (
        None
        if disabled is None
        else {key: key not in disabled for key in reversed(BLOCK)}
    )
    (resource,) = parse_s3_buckets(bucket(PublicAccessBlockConfiguration=block))
    (finding,) = S3Detector().detect(resource)
    assert finding.policy_id == "S3-002"
    assert finding.severity is Severity.HIGH
    if disabled is None:
        assert finding.evidence == (S3Evidence("PublicAccessBlockConfiguration", None),)
    else:
        assert finding.evidence == tuple(
            S3Evidence(f"PublicAccessBlockConfiguration.{key}", False)
            for key in disabled
        )


def test_buckets_are_sorted_and_duplicate_snapshots_are_collapsed() -> None:
    first = bucket(BucketName="example-a", PolicyStatus={"IsPublic": True})
    second = bucket(BucketName="example-b", PolicyStatus={"IsPublic": True})
    duplicate = second | {"Region": "us-east-1"}
    original = parse_s3_buckets([duplicate, second, first])
    assert original == parse_s3_buckets([first, second, duplicate])
    findings = [
        finding for resource in original for finding in S3Detector().detect(resource)
    ]
    assert [(finding.resource_id, finding.policy_id) for finding in findings] == [
        ("example-a", "S3-001"),
        ("example-b", "S3-001"),
    ]


@pytest.mark.parametrize(
    "conflict",
    [
        {"PolicyStatus": {"IsPublic": True}},
        {"PublicAccessBlockConfiguration": None},
        {"Versioning": {"Status": "Suspended"}},
    ],
)
def test_conflicting_bucket_snapshots_fail_validation(
    conflict: dict[str, object],
) -> None:
    with pytest.raises(
        FixtureError, match=r"\$\[1\]: conflicting snapshots for 'example-archive'"
    ):
        parse_s3_buckets([bucket(), bucket(**conflict)])


@pytest.mark.parametrize("field", tuple(bucket()))
def test_missing_bucket_field_is_rejected(field: str) -> None:
    raw = bucket()
    del raw[field]
    with pytest.raises(FixtureError, match=rf"\$\.{field}:"):
        parse_s3_buckets(raw)


@pytest.mark.parametrize("field", tuple(BLOCK))
def test_partial_public_access_block_is_invalid(field: str) -> None:
    block = {key: value for key, value in BLOCK.items() if key != field}
    with pytest.raises(
        FixtureError, match=rf"\.PublicAccessBlockConfiguration\.{field}:"
    ):
        parse_s3_buckets(bucket(PublicAccessBlockConfiguration=block))


@pytest.mark.parametrize(
    ("fields", "path"),
    [
        ({"BucketName": ""}, "BucketName"),
        ({"BucketName": 5}, "BucketName"),
        ({"PolicyStatus": []}, "PolicyStatus"),
        ({"PolicyStatus": None}, "PolicyStatus"),
        ({"PolicyStatus": {}}, "PolicyStatus.IsPublic"),
        ({"PolicyStatus": {"IsPublic": "false"}}, "PolicyStatus.IsPublic"),
        ({"PolicyStatus": {"IsPublic": 0}}, "PolicyStatus.IsPublic"),
        ({"PolicyStatus": {"IsPublic": None}}, "PolicyStatus.IsPublic"),
        ({"PublicAccessBlockConfiguration": False}, "PublicAccessBlockConfiguration"),
        (
            {"PublicAccessBlockConfiguration": {}},
            "PublicAccessBlockConfiguration.BlockPublicAcls",
        ),
        (
            {"PublicAccessBlockConfiguration": BLOCK | {"BlockPublicPolicy": 1}},
            "PublicAccessBlockConfiguration.BlockPublicPolicy",
        ),
        ({"Versioning": None}, "Versioning"),
        ({"Versioning": "Enabled"}, "Versioning"),
        ({"Versioning": {}}, "Versioning.Status"),
        ({"Versioning": {"Status": None}}, "Versioning.Status"),
        ({"Versioning": {"Status": True}}, "Versioning.Status"),
        ({"Versioning": {"Status": []}}, "Versioning.Status"),
        ({"Versioning": {"Status": "Disabled"}}, "Versioning.Status"),
    ],
)
def test_invalid_bucket_fields(fields: dict[str, object], path: str) -> None:
    with pytest.raises(FixtureError) as error:
        parse_s3_buckets(bucket(**fields))
    assert str(error.value).startswith(f"$.{path}:")


@pytest.mark.parametrize(("raw", "path"), [(True, "$"), ([None], "$[0]")])
def test_bucket_entries_must_be_objects(raw: object, path: str) -> None:
    with pytest.raises(FixtureError) as error:
        parse_s3_buckets(raw)
    assert str(error.value) == f"{path}: expected an object"
