# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Azure Activity Log and Google Cloud audit log parsers, and their files."""

import gzip
import io
import json
from pathlib import Path
from typing import Any

import pytest

from prohori.parsers import (
    AzureActivityParser,
    GcpAuditParser,
    ParseStats,
    detect_format,
    iter_text_lines,
    read_lines,
)
from prohori.parsers.azure_activity import action_name
from prohori.parsers.gcp_audit import method_short, service_short
from prohori.parsers.inputs import convert
from prohori.schema import Event

SAMPLES = Path(__file__).resolve().parents[3] / "samples" / "logs"
SUB = "00000000-0000-4000-8000-00000000c0de"
UPN = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"


def azure(**fields: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "time": "2026-10-24T10:00:00Z",
        "resourceId": (
            f"/SUBSCRIPTIONS/{SUB}/RESOURCEGROUPS/PROD-RG/PROVIDERS/"
            "MICROSOFT.COMPUTE/VIRTUALMACHINES/WEB-01"
        ),
        "operationName": "MICROSOFT.COMPUTE/VIRTUALMACHINES/WRITE",
        "category": "Administrative",
        "resultType": "Success",
        "resultSignature": "Succeeded.Created",
        "callerIpAddress": "203.0.113.60",
        "correlationId": "corr-1",
        "identity": {"claims": {UPN: "mallory@contoso.example", "appid": "app-1"}},
    }
    record.update(fields)
    return record


def gcp(**payload: Any) -> dict[str, Any]:
    proto = {
        "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
        "serviceName": "iam.googleapis.com",
        "methodName": "google.iam.admin.v1.CreateServiceAccountKey",
        "resourceName": "projects/-/serviceAccounts/deploy@shop.iam.gserviceaccount.com",
        "authenticationInfo": {"principalEmail": "mallory@example.test"},
        "requestMetadata": {"callerIp": "203.0.113.70", "callerSuppliedUserAgent": "gcloud"},
    }
    proto.update(payload)
    return {
        "protoPayload": proto,
        "insertId": "x1",
        "resource": {"type": "service_account", "labels": {"project_id": "shop-prod"}},
        "timestamp": "2026-10-24T11:00:00.123Z",
        "logName": "projects/shop-prod/logs/cloudaudit.googleapis.com%2Factivity",
    }


def parse(parser: Any, *records: object) -> tuple[list[Event], ParseStats]:
    stats = ParseStats()
    lines = [r if isinstance(r, str) else json.dumps(r) for r in records]
    return list(parser.parse(iter_text_lines(lines), source="t", stats=stats)), stats


class TestAzure:
    def test_storage_layout(self) -> None:
        (event,), stats = parse(AzureActivityParser(), azure())
        assert stats.errors == 0
        assert event.event.action == "azure.compute.virtualmachines.write"
        assert (event.event.outcome, event.event.category) == ("success", "cloud")
        assert event.user.name == "mallory@contoso.example"
        assert str(event.source.ip) == "203.0.113.60"
        assert event.cloud is not None
        assert (event.cloud.provider, event.cloud.account_id) == ("azure", SUB)
        assert event.cloud.service == "MICROSOFT.COMPUTE"
        assert event.extra["resource_group"] == "PROD-RG"
        assert event.extra["app_id"] == "app-1"
        assert event.request_id == "corr-1"

    @pytest.mark.parametrize(
        ("result", "signature", "outcome", "reason"),
        [
            ("Failure", "AuthorizationFailed", "failure", "access_denied"),
            ("Failure", "Conflict", "failure", "Conflict"),
            ("Start", "", "unknown", None),
            ("Succeeded", "", "success", None),
        ],
    )
    def test_outcomes(self, result: str, signature: str, outcome: str, reason: str | None) -> None:
        (event,), _ = parse(
            AzureActivityParser(), azure(resultType=result, resultSignature=signature)
        )
        assert (event.event.outcome, event.event.reason) == (outcome, reason)

    def test_log_analytics_table(self) -> None:
        row = {
            "TimeGenerated": "2026-10-24T10:00:00Z",
            "OperationNameValue": "Microsoft.Authorization/roleAssignments/write",
            "Caller": "admin@contoso.example",
            "CallerIpAddress": "198.51.100.7",
            "ActivityStatusValue": "Success",
            "ResourceId": (
                f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments/r1"
            ),
            "SubscriptionId": SUB,
            "CategoryValue": "Administrative",
        }
        (event,), _ = parse(AzureActivityParser(), row)
        assert event.event.action == "azure.authorization.roleassignments.write"
        assert event.user.name == "admin@contoso.example"
        assert event.cloud is not None
        assert event.cloud.account_id == SUB

    def test_action_names(self) -> None:
        assert action_name("Microsoft.Insights/diagnosticSettings/delete") == (
            "azure.insights.diagnosticsettings.delete"
        )
        assert action_name("Some Odd/Name!") == "azure.some_odd.name"

    def test_invalid_records(self) -> None:
        events, stats = parse(AzureActivityParser(), {"time": "2026-10-24T10:00:00Z"}, "not json")
        assert events == []
        assert stats.errors == 2


class TestGcp:
    def test_audit_entry(self) -> None:
        (event,), stats = parse(GcpAuditParser(), gcp())
        assert stats.errors == 0
        assert event.event.action == "gcp.iam.create_service_account_key"
        assert event.event.outcome == "success"
        assert event.user.name == "mallory@example.test"
        assert event.user_agent == "gcloud"
        assert event.cloud is not None
        assert (event.cloud.provider, event.cloud.account_id) == ("gcp", "shop-prod")
        assert event.extra["method_name"] == "google.iam.admin.v1.CreateServiceAccountKey"
        assert event.extra["audit_log"] == "activity"

    def test_denied_and_private_callers(self) -> None:
        denied = gcp(status={"code": 7, "message": "PERMISSION_DENIED"})
        denied["protoPayload"]["requestMetadata"]["callerIp"] = "private"
        (event,), _ = parse(GcpAuditParser(), denied)
        assert (event.event.outcome, event.event.reason) == ("failure", "access_denied")
        assert event.source.ip is None
        (other,), _ = parse(GcpAuditParser(), gcp(status={"code": 9, "message": "precondition"}))
        assert other.event.reason == "precondition"

    def test_iam_policy_changes_are_account_changes(self) -> None:
        (event,), _ = parse(
            GcpAuditParser(),
            gcp(serviceName="cloudresourcemanager.googleapis.com", methodName="SetIamPolicy"),
        )
        assert (event.event.action, event.event.category) == (
            "gcp.cloudresourcemanager.set_iam_policy",
            "account",
        )

    def test_other_entries_are_skipped(self) -> None:
        text_entry = {"textPayload": "hello", "timestamp": "2026-10-24T11:00:00Z"}
        other_type = gcp(**{"@type": "type.googleapis.com/google.cloud.bigquery.v2.Job"})
        events, stats = parse(GcpAuditParser(), text_entry, other_type)
        assert events == []
        assert stats.errors == 0

    def test_names(self) -> None:
        assert service_short("compute.googleapis.com") == "compute"
        assert method_short("v1.compute.instances.insert") == "insert"


class TestFiles:
    def test_azure_records_file_and_detection(self) -> None:
        with (SAMPLES / "azure-activity.json").open("rb") as raw:
            source = convert(raw)
            lines = list(read_lines(source))
        assert len(lines) == 6
        assert detect_format(lines) == "azure_activity"

    def test_gcloud_array_gzipped_and_detection(self) -> None:
        data = gzip.compress((SAMPLES / "gcp-audit.json").read_bytes())
        lines = list(read_lines(convert(io.BytesIO(data))))
        assert len(lines) == 5
        assert detect_format(lines) == "gcp_audit"
