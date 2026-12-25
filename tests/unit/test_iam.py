"""Exercise IAM fixture validation and detector behavior through their loaders."""

import json
from pathlib import Path

import pytest

from sentinelops.detectors.iam import IAMEventDetector, IAMPolicyDetector
from sentinelops.fixtures import FixtureError
from sentinelops.iam_events import Outcome, load_attachment_approvals, load_iam_events
from sentinelops.iam_policies import load_iam_policies

ACCOUNT = "111122223333"
POLICY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess"
WILDCARD = {"Effect": "Allow", "Action": "*", "Resource": "*"}


def fixture(tmp_path: Path, raw: object) -> Path:
    path = tmp_path / "input.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


def policy(statements: object, name: str = "example-policy") -> dict:
    return {"PolicyId": name, "PolicyDocument": {"Statement": statements}}


def event(**fields: object) -> dict:
    return {
        "eventID": "example-event",
        "eventSource": "iam.amazonaws.com",
        "eventName": "ListRoles",
        "userIdentity": {"type": "IAMUser", "accountId": ACCOUNT},
        **fields,
    }


def attachment(kind: str, **params: object) -> dict:
    return event(
        eventName=f"Attach{kind}Policy",
        requestParameters={
            f"{kind.lower()}Name": "Example",
            "policyArn": POLICY_ARN,
            **params,
        },
    )


def approval(kind: str = "Role", name: str = "Example", arn: str = POLICY_ARN) -> dict:
    return {"PrincipalType": kind, "PrincipalName": name, "PolicyArn": arn}


@pytest.mark.parametrize(
    ("statement", "matches"),
    [
        (WILDCARD, True),
        ({**WILDCARD, "Action": ["iam:GetRole", "*"], "Resource": ["*"]}, True),
        ({**WILDCARD, "Principal": "*"}, True),
        (
            {**WILDCARD, "NotPrincipal": {"AWS": ["arn:aws:iam::111122223333:root"]}},
            True,
        ),
        ({**WILDCARD, "Action": "s3:*"}, False),
        ({**WILDCARD, "Action": ["iam:*", "s3:*"]}, False),
        ({**WILDCARD, "Resource": "arn:aws:s3:::sample/*"}, False),
        (
            {**WILDCARD, "Resource": ["arn:aws:s3:::sample/*", "arn:aws:s3:::other/*"]},
            False,
        ),
        ({**WILDCARD, "Effect": "Deny"}, False),
        (
            {**WILDCARD, "Condition": {"Bool": {"aws:MultiFactorAuthPresent": True}}},
            False,
        ),
        (
            {**WILDCARD, "Condition": {"NumericLessThan": {"s3:max-keys": [10, 12.5]}}},
            False,
        ),
        ({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}, False),
        (
            {"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:s3:::sample/*"},
            False,
        ),
    ],
)
def test_wildcard_policy(statement: dict, matches: bool, tmp_path: Path) -> None:
    (resource,) = load_iam_policies(fixture(tmp_path, policy(statement)))
    findings = IAMPolicyDetector().detect(resource)
    assert bool(findings) is matches
    if matches:
        (finding,) = findings
        assert (finding.policy_id, finding.severity, finding.resource_id) == (
            "IAM-001",
            "HIGH",
            "example-policy",
        )
        (evidence,) = finding.evidence
        assert (
            evidence.statement_index,
            evidence.sid,
            evidence.action,
            evidence.resource,
        ) == (0, None, "*", "*")


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (7, "expected an object"),
        ({"PolicyId": " "}, "PolicyId"),
        (
            {"PolicyId": "test", "PolicyDocument": json.dumps(WILDCARD)},
            "PolicyDocument",
        ),
        (
            {
                "PolicyId": "test",
                "PolicyDocument": {"Statement": WILDCARD, "Version": "latest"},
            },
            "Version",
        ),
        (
            {"PolicyId": "test", "PolicyDocument": {"Statements": []}},
            "unsupported fields",
        ),
        (policy([]), "at least one statement"),
        (policy([WILDCARD, 3]), "Statement[1]"),
        (policy({**WILDCARD, "Effect": ["Allow"]}), "Effect"),
        (policy({**WILDCARD, "Action": 0}), "Action"),
        (policy({**WILDCARD, "Action": ["*", None]}), "Action[1]"),
        (policy({**WILDCARD, "Action": " * "}), "surrounding whitespace"),
        (policy({**WILDCARD, "Action": []}), "at least one value"),
        (policy({**WILDCARD, "NotAction": "*"}), "exactly one of Action"),
        (policy({"Effect": "Allow", "Resource": "*"}), "exactly one of Action"),
        (policy({**WILDCARD, "NotResource": "*"}), "exactly one of Resource"),
        (policy({**WILDCARD, "Resource": {}}), "Resource"),
        (policy({**WILDCARD, "When": {}}), "unsupported fields"),
        (policy({**WILDCARD, "Condition": None}), "Condition"),
        (policy({**WILDCARD, "Condition": {}}), "condition operator"),
        (policy({**WILDCARD, "Condition": {"Bool": []}}), "Condition.Bool"),
        (policy({**WILDCARD, "Condition": {"Bool": {}}}), "condition key"),
        (
            policy({**WILDCARD, "Condition": {"Bool": {"aws:SecureTransport": []}}}),
            "scalar values",
        ),
        (
            policy(
                {**WILDCARD, "Condition": {"Bool": {"aws:SecureTransport": [True, {}]}}}
            ),
            "scalar values",
        ),
        (
            policy({**WILDCARD, "Principal": {}, "NotPrincipal": "*"}),
            "mutually exclusive",
        ),
        (policy({**WILDCARD, "Principal": {}}), "principal type"),
        (policy({**WILDCARD, "Principal": {"Unknown": "*"}}), "unsupported fields"),
        (policy({**WILDCARD, "Sid": False}), "Sid"),
    ],
)
def test_malformed_policy(raw: object, message: str, tmp_path: Path) -> None:
    with pytest.raises(FixtureError) as error:
        load_iam_policies(fixture(tmp_path, raw))
    assert message in str(error.value)


def test_policy_inventory_sorting_deduplication_and_statement_evidence(
    tmp_path: Path,
) -> None:
    first = policy(WILDCARD, "a")
    equivalent = policy([{**WILDCARD, "Action": ["*", "*"], "Resource": ["*"]}], "a")
    second = policy(
        [WILDCARD, {**WILDCARD, "Effect": "Deny"}, {**WILDCARD, "Sid": "AnotherAllow"}],
        "b",
    )
    second["PolicyDocument"].update({"Version": "2012-10-17", "Id": "Example"})
    resources = load_iam_policies(fixture(tmp_path, [second, first, equivalent]))
    assert [resource.policy_id for resource in resources] == ["a", "b"]
    (finding,) = IAMPolicyDetector().detect(resources[1])
    assert [(item.statement_index, item.sid) for item in finding.evidence] == [
        (0, None),
        (2, "AnotherAllow"),
    ]


def test_conflicting_policy_snapshots(tmp_path: Path) -> None:
    with pytest.raises(FixtureError, match="conflicting policy snapshots"):
        load_iam_policies(
            fixture(
                tmp_path, [policy(WILDCARD), policy({**WILDCARD, "Resource": "other"})]
            )
        )


@pytest.mark.parametrize(
    ("fields", "outcome"),
    [
        ({}, Outcome.SUCCESS),
        ({"errorCode": "AccessDenied"}, Outcome.FAILED),
        ({"errorMessage": "Access denied"}, Outcome.FAILED),
        (
            {"eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin"},
            Outcome.UNKNOWN,
        ),
        (
            {
                "eventSource": "signin.amazonaws.com",
                "eventName": "ConsoleLogin",
                "errorMessage": "Failed authentication",
            },
            Outcome.FAILED,
        ),
        (
            {
                "eventSource": "signin.amazonaws.com",
                "eventName": "ConsoleLogin",
                "responseElements": {"ConsoleLogin": "Success"},
            },
            Outcome.SUCCESS,
        ),
        (
            {
                "eventSource": "signin.amazonaws.com",
                "eventName": "ConsoleLogin",
                "responseElements": {"ConsoleLogin": "Failure"},
            },
            Outcome.FAILED,
        ),
    ],
)
def test_root_evidence(fields: dict, outcome: Outcome, tmp_path: Path) -> None:
    raw = event(
        userIdentity={
            "type": "Root",
            "accountId": ACCOUNT,
            "arn": f"arn:aws:iam::{ACCOUNT}:root",
            "principalId": ACCOUNT,
            "userName": "example-owner",
        },
        sourceIPAddress="192.0.2.4",
        **fields,
    )
    (activity,) = load_iam_events(fixture(tmp_path, raw))
    (finding,) = IAMEventDetector(frozenset()).detect(activity)
    assert (finding.policy_id, finding.severity, finding.resource_id) == (
        "IAM-002",
        "HIGH",
        raw["eventID"],
    )
    (evidence,) = finding.evidence
    assert vars(evidence) == {
        "event_id": raw["eventID"],
        "event_name": raw["eventName"],
        "event_source": raw["eventSource"],
        "identity_type": "Root",
        "account_id": ACCOUNT,
        "outcome": outcome,
    }


@pytest.mark.parametrize(
    "identity",
    [
        {"type": "IAMUser", "userName": "root"},
        {"type": "AssumedRole", "sessionContext": {"sessionIssuer": {"type": "Root"}}},
        {"arn": f"arn:aws:iam::{ACCOUNT}:root", "principalId": ACCOUNT},
        {},
    ],
)
def test_non_root_or_incomplete_identity(identity: dict, tmp_path: Path) -> None:
    (activity,) = load_iam_events(fixture(tmp_path, event(userIdentity=identity)))
    assert IAMEventDetector(frozenset()).detect(activity) == ()


@pytest.mark.parametrize("kind", ["Role", "User", "Group"])
@pytest.mark.parametrize("approved", [True, False])
def test_managed_policy_attachment(kind: str, approved: bool, tmp_path: Path) -> None:
    raw = attachment(kind)
    raw.update({"responseElements": None, "approved": True})
    raw["requestParameters"]["approval"] = approval(kind)
    (activity,) = load_iam_events(fixture(tmp_path, raw))
    config = {
        "ApprovedAttachments": [approval(kind), approval(kind)] if approved else []
    }
    allowed = load_attachment_approvals(fixture(tmp_path, config))
    findings = IAMEventDetector(allowed).detect(activity)
    if approved:
        assert len(allowed) == 1
        assert findings == ()
    else:
        (finding,) = findings
        assert (finding.policy_id, finding.severity, finding.resource_id) == (
            "IAM-003",
            "HIGH",
            raw["eventID"],
        )
        (evidence,) = finding.evidence
        assert vars(evidence) == {
            "event_id": raw["eventID"],
            "event_name": f"Attach{kind}Policy",
            "principal_type": kind,
            "principal_name": "Example",
            "policy_arn": POLICY_ARN,
            "outcome": Outcome.SUCCESS,
        }


@pytest.mark.parametrize(
    "entries",
    [
        [approval("Group")],
        [approval(name="example")],
        [approval(arn="arn:aws:iam::aws:policy/PowerUserAccess")],
        [approval("User"), approval(name="Other")],
    ],
)
def test_attachment_requires_exact_approval_tuple(
    entries: list[dict], tmp_path: Path
) -> None:
    (activity,) = load_iam_events(fixture(tmp_path, attachment("Role")))
    approvals = load_attachment_approvals(
        fixture(tmp_path, {"ApprovedAttachments": entries})
    )
    assert [
        finding.policy_id for finding in IAMEventDetector(approvals).detect(activity)
    ] == ["IAM-003"]


@pytest.mark.parametrize(
    "fields",
    [
        {"errorCode": "AccessDenied"},
        {"errorMessage": "Access denied", "requestParameters": None},
        {"errorCode": "AccessDenied", "requestParameters": {"roleName": "Example"}},
        {"errorCode": "AccessDenied", "requestParameters": {"policyArn": POLICY_ARN}},
        {"eventSource": "other.amazonaws.com", "requestParameters": None},
        {"eventName": "AttachThingPolicy"},
    ],
)
def test_failed_or_unrelated_attachment(fields: dict, tmp_path: Path) -> None:
    raw = {**attachment("Role"), **fields}
    (activity,) = load_iam_events(fixture(tmp_path, raw))
    assert IAMEventDetector(frozenset()).detect(activity) == ()


def test_failed_attachment_can_omit_parameters(tmp_path: Path) -> None:
    raw = event(eventName="AttachRolePolicy", errorCode="AccessDenied")
    (activity,) = load_iam_events(fixture(tmp_path, raw))
    assert activity.outcome is Outcome.FAILED
    assert IAMEventDetector(frozenset()).detect(activity) == ()


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (event(eventID=""), "eventID"),
        (event(eventSource=3), "eventSource"),
        (event(eventName=None), "eventName"),
        (event(eventTime=3), "eventTime"),
        (event(userIdentity=[]), "userIdentity"),
        (event(userIdentity={"type": 3}), "userIdentity.type"),
        (event(userIdentity={"type": "Root"}), "accountId: required"),
        (event(userIdentity={"type": "Root", "accountId": "123"}), "12-digit"),
        (
            event(
                userIdentity={
                    "type": "Root",
                    "accountId": ACCOUNT,
                    "arn": "arn:aws:iam::999988887777:root",
                }
            ),
            "root ARN",
        ),
        (event(errorCode=None), "errorCode"),
        (event(errorMessage=" "), "errorMessage"),
        (
            event(
                eventSource="signin.amazonaws.com",
                eventName="ConsoleLogin",
                responseElements=[],
            ),
            "responseElements",
        ),
        (
            event(
                eventSource="signin.amazonaws.com",
                eventName="ConsoleLogin",
                responseElements={"ConsoleLogin": False},
            ),
            "expected Success or Failure",
        ),
        (
            event(
                eventSource="signin.amazonaws.com",
                eventName="ConsoleLogin",
                responseElements={"ConsoleLogin": "Success"},
                errorCode="Failure",
            ),
            "conflicts with an error",
        ),
        (event(eventName="AttachRolePolicy"), "requestParameters"),
        ({**attachment("Role"), "requestParameters": []}, "requestParameters"),
        (attachment("User", userName=""), "userName"),
        (attachment("Group", groupName="*"), "exact IAM principal name"),
        (attachment("Group", policyArn="arn:aws:s3:::example"), "managed policy ARN"),
        (
            attachment("Group", policyArn="arn:aws:iam::aws:policy/path/*"),
            "managed policy ARN",
        ),
        (
            attachment("Role", policyArn="arn:aws:iam::aws:policy/a?/ReadOnlyAccess"),
            "managed policy ARN",
        ),
        (
            {
                **attachment("Role"),
                "errorCode": "Denied",
                "requestParameters": {"roleName": 3},
            },
            "roleName",
        ),
    ],
)
def test_malformed_activity(raw: dict, message: str, tmp_path: Path) -> None:
    with pytest.raises(FixtureError) as error:
        load_iam_events(fixture(tmp_path, raw))
    assert message in str(error.value)


@pytest.mark.parametrize(
    "change",
    [
        {"eventName": "GetRole"},
        {"eventTime": "2026-01-01T00:00:00Z"},
        {"errorCode": "AccessDenied"},
        {"userIdentity": {"type": "Root", "accountId": ACCOUNT}},
        {"requestParameters": {"roleName": "Other", "policyArn": POLICY_ARN}},
    ],
)
def test_conflicting_events(change: dict, tmp_path: Path) -> None:
    original = attachment("Role")
    with pytest.raises(FixtureError, match="conflicting events"):
        load_iam_events(fixture(tmp_path, [original, {**original, **change}]))


def test_event_inventory_deduplicates_and_sorts(tmp_path: Path) -> None:
    earlier = {
        **attachment("Role"),
        "eventID": "a",
        "userIdentity": {"type": "Root", "accountId": ACCOUNT},
    }
    later = {**attachment("User"), "eventID": "b"}
    activities = load_iam_events(
        fixture(tmp_path, [later, earlier, {**earlier, "approved": True}])
    )
    findings = [
        (finding.resource_id, finding.policy_id)
        for activity in activities
        for finding in IAMEventDetector(frozenset()).detect(activity)
    ]
    assert findings == [("a", "IAM-002"), ("a", "IAM-003"), ("b", "IAM-003")]


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ([], "expected an object"),
        ({}, "expected only ApprovedAttachments"),
        (
            {"ApprovedAttachments": [], "Extra": True},
            "expected only ApprovedAttachments",
        ),
        ({"ApprovedAttachments": None}, "expected an array"),
        ({"ApprovedAttachments": [None]}, "expected an object"),
        ({"ApprovedAttachments": [{"PrincipalType": "Role"}]}, "expected exactly"),
        ({"ApprovedAttachments": [approval("role")]}, "expected Role, User, or Group"),
        ({"ApprovedAttachments": [approval(name="*")]}, "exact IAM principal name"),
        ({"ApprovedAttachments": [approval(arn="*")]}, "managed policy ARN"),
    ],
)
def test_malformed_approval_configuration(
    config: object, message: str, tmp_path: Path
) -> None:
    path = fixture(tmp_path, config)
    with pytest.raises(FixtureError) as error:
        load_attachment_approvals(path)
    assert f"approval configuration {path}" in str(error.value)
    assert message in str(error.value)
