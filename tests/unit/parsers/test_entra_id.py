# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Microsoft Entra ID parser (1.3): sign-ins, audit records and risk detections."""

import json
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from prohori.parsers import EntraIdParser, ParseStats, detect_format, iter_text_lines, read_lines
from prohori.parsers.entra_id import is_entra_id, record_kind
from prohori.parsers.inputs import open_log
from prohori.rules import RuleEngine, compile_rule
from prohori.rules.sigma import convert_rule
from prohori.schema import Event

SAMPLE = Path(__file__).resolve().parents[3] / "samples" / "logs" / "entra-id.json"


def parse(*records: dict[str, Any]) -> tuple[list[Event], ParseStats]:
    stats = ParseStats()
    lines = [json.dumps(r) for r in records]
    return list(EntraIdParser().parse(iter_text_lines(lines), source="t", stats=stats)), stats


def sample() -> list[Event]:
    records = json.loads(SAMPLE.read_text(encoding="utf-8"))["records"]
    events, stats = parse(*records)
    assert stats.errors == 0
    return events


def test_sample_export() -> None:
    success, failure, audit, risk = sample()
    assert success.event.action == "auth.signin.success"
    assert success.user.name == "alice@bookshop.example"
    assert str(success.source.ip) == "192.0.2.10"
    assert success.extra["country"] == "BD"
    assert success.extra["authentication_requirement"] == "multiFactorAuthentication"
    assert success.user_agent is not None
    assert failure.event.action == "auth.signin.failure"
    assert failure.event.reason is not None
    assert failure.extra["result_type"] == "50126"
    assert failure.user_agent == "python-requests/2.32.3"
    assert audit.event.action == "entra.audit.add_member_to_role"
    assert audit.extra["activity"] == "Add member to role"
    assert audit.user.name == "alice@bookshop.example"
    assert audit.extra["target_upn"] == "bilal@bookshop.example"
    assert audit.extra["modified_properties"] == "Role.DisplayName, Role.TemplateId"
    assert audit.event.outcome == "success"
    assert risk.event.action == "entra.risk.unfamiliarfeatures"
    assert risk.extra["risk_event_type"] == "unfamiliarFeatures"
    assert risk.request_id == failure.request_id


def test_log_analytics_rows() -> None:
    signin = {
        "TimeGenerated": "2026-10-24T14:00:00Z",
        "Type": "SigninLogs",
        "UserPrincipalName": "alice@bookshop.example",
        "IPAddress": "192.0.2.10",
        "ResultType": "50053",
        "ResultDescription": "Account is locked",
        "AppDisplayName": "Azure Portal",
        "Status": {"errorCode": 50053, "failureReason": "Account is locked"},
        "Location": "BD",
        "LocationDetails": {"countryOrRegion": "BD"},
    }
    audit = {
        "TimeGenerated": "2026-10-24T14:05:00Z",
        "ActivityDisplayName": "Update user",
        "Category": "UserManagement",
        "Result": "failure",
        "InitiatedBy": {"app": {"displayName": "Sync App", "servicePrincipalId": "sp-1"}},
        "TargetResources": [],
    }
    risk = {
        "TimeGenerated": "2026-10-24T14:06:00Z",
        "RiskEventType": "anonymizedIPAddress",
        "IpAddress": "203.0.113.9",
        "UserPrincipalName": "bilal@bookshop.example",
        "ActivityDateTime": "2026-10-24T14:01:00Z",
    }
    (one, two, three), stats = parse(signin, audit, risk)
    assert stats.errors == 0
    assert (one.event.action, one.extra["result_type"]) == ("auth.signin.failure", "50053")
    assert one.extra["country"] == "BD"
    assert (two.event.action, two.event.outcome) == ("entra.audit.update_user", "failure")
    assert (two.user.name, two.user.id) == ("Sync App", "sp-1")
    assert three.event.action == "entra.risk.anonymizedipaddress"
    assert three.timestamp.minute == 6  # when it was logged; the activity's time is kept
    assert three.extra["activity_time"] == "2026-10-24T14:01:00Z"


@pytest.mark.parametrize(
    ("record", "kind"),
    [
        ({"category": "NonInteractiveUserSignInLogs"}, "signin"),
        ({"category": "AuditLogs"}, "audit"),
        ({"category": "UserRiskEvents"}, "risk"),
        ({"category": "Administrative", "operationName": "x"}, None),  # Azure Activity
        ({"TimeGenerated": "t", "Type": "AADUserRiskEvents"}, "risk"),
        ({"TimeGenerated": "t", "Type": "AzureActivity"}, None),
        (
            {
                "TimeGenerated": "t",
                "UserPrincipalName": "u",
                "ResultType": "0",
                "AppDisplayName": "a",
            },
            "signin",
        ),
        ({"TimeGenerated": "t", "ActivityDisplayName": "a", "InitiatedBy": {}}, "audit"),
        ({"TimeGenerated": "t"}, None),
        ({"time": "t"}, None),
    ],
)
def test_record_kind(record: dict[str, Any], kind: str | None) -> None:
    assert record_kind(record) == kind
    assert is_entra_id(record) == (kind is not None)


def test_malformed_records() -> None:
    _, stats = parse(
        {"category": "AzureActivityNot"},
        {"category": "SignInLogs"},  # no time
        {"category": "AuditLogs", "time": "2026-10-24T14:00:00Z"},  # no activity
        {"category": "UserRiskEvents", "time": "2026-10-24T14:00:00Z"},  # no type
    )
    assert stats.errors == 4


def test_records_file_is_split_and_detected() -> None:
    with open_log(SAMPLE) as opened:
        lines = list(read_lines(opened))
    assert len(lines) == 4
    assert detect_format(lines) == "entra_id"


def test_builtin_sign_in_rules_see_entra_failures() -> None:
    failures = [
        {
            "time": f"2026-10-24T14:{n:02d}:00Z",
            "category": "SignInLogs",
            "resultType": "50126",
            "properties": {
                "userPrincipalName": f"user{n}@bookshop.example",
                "ipAddress": "203.0.113.50",
                "status": {"errorCode": 50126},
            },
        }
        for n in range(12)
    ]
    events, _ = parse(*failures)
    assert all(e.event.action == "auth.signin.failure" for e in events)


@pytest.mark.parametrize(
    ("service", "selection", "expected"),
    [
        ("signinlogs", {"ResultType": 50126}, 1),
        (
            "signinlogs",
            {"Status": "Success", "AuthenticationRequirement": "multiFactorAuthentication"},
            1,
        ),
        ("auditlogs", {"properties.message": "Add member to role"}, 1),
        ("auditlogs", {"OperationName": "Add member to role", "Status": "success"}, 1),
        ("riskdetection", {"riskEventType": "unfamiliarFeatures"}, 1),
    ],
)
def test_sigma_entra_rules_fire(service: str, selection: dict[str, Any], expected: int) -> None:
    result = convert_rule(
        {
            "title": "t",
            "id": "5f0c7a1e-0000-4000-8000-0000000000b1",
            "status": "test",
            "logsource": {"product": "azure", "service": service},
            "detection": {"selection": selection, "condition": "selection"},
        }
    )
    assert result.converted, result.reason
    compiled = compile_rule(result.rule).rule
    assert compiled is not None
    assert len(list(RuleEngine([compiled]).run(sample()))) == expected


@settings(max_examples=200, deadline=None)
@given(
    st.sampled_from(["SignInLogs", "AuditLogs", "UserRiskEvents"]),
    st.dictionaries(
        st.sampled_from(
            [
                "status",
                "resultType",
                "initiatedBy",
                "targetResources",
                "riskEventType",
                "activityDisplayName",
                "ipAddress",
                "deviceDetail",
                "location",
                "userId",
            ]
        ),
        st.recursive(
            st.none() | st.booleans() | st.integers() | st.text(max_size=20),
            lambda inner: (
                st.lists(inner, max_size=3)
                | st.dictionaries(st.text(max_size=8), inner, max_size=3)
            ),
            max_leaves=8,
        ),
    ),
)
def test_hostile_records_never_crash(category: str, properties: dict[str, Any]) -> None:
    record = {"time": "2026-10-24T14:00:00Z", "category": category, "properties": properties}
    events, stats = parse(record)
    assert stats.events + stats.errors == 1
    assert len(events) == stats.events
