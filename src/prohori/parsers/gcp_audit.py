# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Parser for Google Cloud audit logs (Cloud Audit Logs ``LogEntry`` records), from 1.3.

Each line is one ``LogEntry`` whose ``protoPayload`` is an ``AuditLog``
(``type.googleapis.com/google.cloud.audit.AuditLog``), as exported to Cloud Storage or Pub/Sub
or printed by ``gcloud logging read --format=json`` (a JSON array, split into one entry per line
when the file is opened). Entries with another payload are skipped.

Schemas: https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry and
https://cloud.google.com/logging/docs/reference/audit/auditlog/rest/Shared.Types/AuditLog.

==========================================  =====================================================
LogEntry / AuditLog field                    Event field
==========================================  =====================================================
``timestamp``                                ``timestamp``
``protoPayload.serviceName``                 ``cloud.service``, and the service in
                                             ``event.action``
``protoPayload.methodName``                  ``event.action`` (``gcp.<service>.<method>``, the last
                                             part in snake case), ``extra.method_name`` as written
``protoPayload.status.code``                 ``event.outcome`` failure when not 0;
                                             ``event.reason`` ``access_denied`` for 7
                                             (PERMISSION_DENIED) and 16 (UNAUTHENTICATED)
``authenticationInfo.principalEmail``        ``user.name``
``requestMetadata.callerIp``                 ``source.ip`` (``private`` and ``gce-internal-ip``
                                             give none)
``requestMetadata.callerSuppliedUserAgent``  ``user_agent``
``resource.labels.project_id``               ``cloud.account_id``
``protoPayload.resourceName``                ``extra.resource_name``
``logName``                                  ``extra.audit_log`` (``activity``, ``data_access``,
                                             ``system_event`` or ``policy``)
==========================================  =====================================================
"""

import re
from typing import Any
from urllib.parse import unquote

from prohori.parsers.base import LineParser, ParseError
from prohori.parsers.cloudtrail import snake_case
from prohori.parsers.network import parse_iso
from prohori.parsers.registry import register
from prohori.parsers.util import load_json_object, normalise_ip
from prohori.schema import Event
from prohori.schema.ids import event_id

AUDIT_LOG_TYPE = "type.googleapis.com/google.cloud.audit.AuditLog"
#: gRPC status codes of a caller that was not allowed or not signed in.
DENIED_CODES = frozenset({7, 16})
_NOT_WORD_RE = re.compile(r"[^a-z0-9]+")
#: Services whose writes change who may do what (category ``account``).
_IAM_SERVICES = frozenset({"iam", "cloudresourcemanager"})
_IAM_PREFIXES = ("Set", "Create", "Delete", "Update", "Patch", "Undelete", "Enable", "Disable")


def _text(value: object) -> str | None:
    if isinstance(value, str):
        return value.strip() or None
    return None


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def is_gcp_audit(record: dict[str, Any]) -> bool:
    """Whether ``record`` is a LogEntry with an AuditLog payload."""
    payload = _dict(record.get("protoPayload"))
    if payload.get("@type") == AUDIT_LOG_TYPE:
        return True
    log = record.get("logName")
    return isinstance(log, str) and audit_log_name(log) is not None and bool(payload)


#: ``projects/ID/logs/cloudaudit.googleapis.com%2Factivity`` and the folder, organisation and
#: billing-account forms: the audit log's kind at the end.
_AUDIT_LOG_RE = re.compile(
    r"^(?:projects|folders|organizations|billingAccounts)/[^/]+/logs/"
    r"cloudaudit\.googleapis\.com/(activity|data_access|system_event|policy)$"
)


def audit_log_name(log_name: str) -> str | None:
    """``activity``, ``data_access``, ``system_event`` or ``policy`` for a Cloud Audit Logs
    log name, else ``None``."""
    match = _AUDIT_LOG_RE.match(unquote(log_name))
    return match.group(1) if match else None


def service_short(service: str) -> str:
    """``compute.googleapis.com`` -> ``compute``."""
    head = service.lower().removesuffix(".googleapis.com").split(".")[0]
    return _NOT_WORD_RE.sub("_", head).strip("_")


def method_short(method: str) -> str:
    """``v1.compute.instances.insert`` -> ``insert``; ``...CreateServiceAccountKey`` ->
    ``create_service_account_key``."""
    return snake_case(method.rsplit(".", 1)[-1])


@register
class GcpAuditParser(LineParser):
    """Parse Google Cloud audit log entries (one per line) into events.

    Args:
        log_source: Value for ``log_source``.
    """

    name = "gcp_audit"

    def __init__(self, *, log_source: str = "gcp-audit") -> None:
        self.log_source = log_source

    def parse_line(self, line: str, number: int, source: str) -> Event | None:
        record = load_json_object(line)
        if isinstance(record.get("cloudtrail_error"), str):  # from the record splitter
            raise ParseError(record["cloudtrail_error"][:200])
        payload = _dict(record.get("protoPayload"))
        if not payload:
            return None  # another kind of log entry
        if payload.get("@type") not in (None, AUDIT_LOG_TYPE):
            return None
        when = record.get("timestamp")
        service = _text(payload.get("serviceName"))
        method = _text(payload.get("methodName"))
        if not isinstance(when, str) or service is None or method is None:
            raise ParseError("not an audit log entry: missing timestamp, serviceName or methodName")
        timestamp = parse_iso(when, "timestamp")
        short = service_short(service)
        name = method_short(method)
        if not short or not name:
            raise ParseError(f"invalid serviceName or methodName {method[:40]!r}")
        status = _dict(payload.get("status"))
        code = status.get("code")
        code = code if isinstance(code, int) and not isinstance(code, bool) else 0
        message = _text(status.get("message"))
        auth = _dict(payload.get("authenticationInfo"))
        request = _dict(payload.get("requestMetadata"))
        labels = _dict(_dict(record.get("resource")).get("labels"))
        log = _text(record.get("logName")) or ""
        method_name = method.rsplit(".", 1)[-1]
        category = (
            "account"
            if (short in _IAM_SERVICES and method_name.startswith(_IAM_PREFIXES))
            or method_name == "SetIamPolicy"
            else "cloud"
        )
        extra = {
            "method_name": method[:200],
            "resource_name": (_text(payload.get("resourceName")) or "")[:300] or None,
            "resource_type": _text(_dict(record.get("resource")).get("type")),
            "audit_log": audit_log_name(log),
            "status_code": code or None,
            "status_message": message[:200] if message else None,
            "service_account_key": _text(auth.get("serviceAccountKeyName")),
            "insert_id": _text(record.get("insertId")),
        }
        return Event.model_validate(
            {
                "id": event_id(self.log_source, timestamp, line, f"{source}:{number}"),
                "timestamp": timestamp,
                "log_source": self.log_source,
                "event": {
                    "action": f"gcp.{short}.{name}"[:128].rstrip("._"),
                    "category": category,
                    "outcome": "failure" if code else "success",
                    "reason": ("access_denied" if code in DENIED_CODES else message)
                    if code
                    else None,
                },
                "source": {"ip": normalise_ip(_text(request.get("callerIp")))},
                "user": {"name": _text(auth.get("principalEmail"))},
                "user_agent": _text(request.get("callerSuppliedUserAgent")),
                "cloud": {
                    "provider": "gcp",
                    "account_id": _text(labels.get("project_id")),
                    "region": _text(labels.get("location")) or _text(labels.get("zone")),
                    "service": service,
                },
                "raw": line,
                "extra": {key: value for key, value in extra.items() if value is not None},
            }
        )
