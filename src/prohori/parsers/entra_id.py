# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Parser for Microsoft Entra ID (Azure AD) sign-in, audit and risk-detection logs, from 1.3.

Each line is one record, in either layout Microsoft documents:

* the **diagnostic-settings export** to a storage account or Event Hubs: the Azure Monitor
  resource-log envelope (``time``, ``category``, ``operationName``, ``resultType``,
  ``callerIpAddress``, ...) with the record in ``properties``, named as in Microsoft Graph's
  ``signIn``, ``directoryAudit`` and ``riskDetection`` resources; also inside a
  ``{"records": [...]}`` file, which is split into one record per line when the file is opened;
* the **Log Analytics** ``SigninLogs``, ``AADNonInteractiveUserSignInLogs``, ``AuditLogs`` and
  ``AADUserRiskEvents`` rows (``TimeGenerated``, ``UserPrincipalName``, ``IPAddress``,
  ``ActivityDisplayName``, ``RiskEventType``, ...).

The kind of record comes from ``category`` (``SignInLogs``, ``NonInteractiveUserSignInLogs``,
``ServicePrincipalSignInLogs``, ``ManagedIdentitySignInLogs``, ``AuditLogs``,
``UserRiskEvents``) or, in a Log Analytics row, from ``Type`` or the columns present.
Schemas: https://learn.microsoft.com/graph/api/resources/signin,
https://learn.microsoft.com/graph/api/resources/directoryaudit,
https://learn.microsoft.com/graph/api/resources/riskdetection and the Log Analytics tables
``SigninLogs``, ``AuditLogs`` and ``AADUserRiskEvents``.

============================  =====================================================================
Record field                  Event field
============================  =====================================================================
``time`` / ``TimeGenerated``  ``timestamp``: when the record was logged, so records stay in order
**Sign-ins**
``resultType`` / ``status``   ``event.action`` ``auth.signin.success`` (``0``) or
``.errorCode``                ``auth.signin.failure``; the code in ``extra.result_type``, the
                              reason (``resultDescription`` / ``status.failureReason``) in
                              ``extra.result_description``
``userPrincipalName``         ``user.name``; ``userId`` in ``user.id``
``ipAddress``                 ``source.ip``
``userAgent``                 ``user_agent``
``appDisplayName``, ``appId``  ``extra.app_display_name``, ``extra.app_id``; ``clientAppUsed`` in
                              ``extra.client_app``; ``resourceDisplayName`` in
                              ``extra.resource_display_name``
``deviceDetail``              ``extra.device_id``, ``device_trust_type``, ``device_compliant``,
                              ``device_os``, ``device_browser``
``location``                  ``extra.country`` (``countryOrRegion``)
others                        ``extra.authentication_requirement``,
                              ``conditional_access_status``, ``risk_state``,
                              ``risk_level_during_signin``, ``interactive``, ``home_tenant_id``,
                              ``resource_tenant_id``
**Audit**
``activityDisplayName``       ``extra.activity`` as written; ``event.action``
                              ``entra.audit.<activity>`` in lower case with ``_`` for spaces
``category``                  ``extra.audit_category``; ``loggedByService`` in
                              ``extra.logged_by_service``; ``operationType`` in
                              ``extra.operation_type``
``result``                    ``event.outcome``; ``resultReason`` in ``extra.result_reason``
``initiatedBy``               ``user.name`` / ``user.id`` (a user's UPN and id, or an app's name
                              and id), ``source.ip``
``targetResources``           ``extra.target_name``, ``target_type``, ``target_upn`` (the first
                              target), ``extra.modified_properties`` (names, joined)
**Risk detections**
``riskEventType``             ``extra.risk_event_type``; ``event.action``
                              ``entra.risk.<type>`` in lower case
others                        ``user.name``, ``user.id``, ``source.ip``, ``extra.risk_level``,
                              ``risk_state``, ``risk_detail``, ``detection_timing``,
                              ``risk_source``
============================  =====================================================================

Every event has ``extra.entra_category`` (the record's category) and ``request_id`` (the
correlation id).
"""

import re
from typing import Any

from prohori.parsers.base import LineParser, ParseError
from prohori.parsers.network import parse_iso
from prohori.parsers.registry import register
from prohori.parsers.util import load_json_object, normalise_ip
from prohori.schema import Event
from prohori.schema.ids import event_id

SIGNIN_CATEGORIES = frozenset(
    {
        "signinlogs",
        "noninteractiveusersigninlogs",
        "serviceprincipalsigninlogs",
        "managedidentitysigninlogs",
    }
)
AUDIT_CATEGORIES = frozenset({"auditlogs"})
RISK_CATEGORIES = frozenset({"userriskevents"})
#: Log Analytics table names (``Type``) and the kind of record each holds.
TABLES = {
    "signinlogs": "signin",
    "aadnoninteractiveusersigninlogs": "signin",
    "aadserviceprincipalsigninlogs": "signin",
    "aadmanagedidentitysigninlogs": "signin",
    "auditlogs": "audit",
    "aaduserriskevents": "risk",
}
_NOT_ACTION_RE = re.compile(r"[^a-z0-9]+")


def _text(value: object, limit: int = 256) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return str(value)
    if isinstance(value, str):
        return value.strip()[:limit] or None
    return None


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _get(record: dict[str, Any], *names: str) -> object:
    """The first of ``names`` the record has a value for, comparing names without case."""
    lowered = {str(key).lower(): value for key, value in record.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value is not None and value != "":
            return value
    return None


def _flag(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in {"true", "false"}:
        return value.lower() == "true"
    return None


def _slug(text: str) -> str:
    return _NOT_ACTION_RE.sub("_", text.lower()).strip("_")[:96] or "unknown"


def record_kind(record: dict[str, Any]) -> str | None:
    """``signin``, ``audit`` or ``risk`` for an Entra ID record in either layout, else ``None``."""
    category = record.get("category")
    if isinstance(category, str):
        name = category.lower()
        if name in SIGNIN_CATEGORIES:
            return "signin"
        if name in AUDIT_CATEGORIES:
            return "audit"
        if name in RISK_CATEGORIES:
            return "risk"
        return None
    if "TimeGenerated" not in record:
        return None
    table = record.get("Type")
    if isinstance(table, str):
        return TABLES.get(table.lower())
    # A Log Analytics row exported without its table name: told apart by its columns.
    if "RiskEventType" in record:
        return "risk"
    if "ActivityDisplayName" in record and "InitiatedBy" in record:
        return "audit"
    if "UserPrincipalName" in record and "ResultType" in record and "AppDisplayName" in record:
        return "signin"
    return None


def is_entra_id(record: dict[str, Any]) -> bool:
    """Whether ``record`` is an Entra ID sign-in, audit or risk-detection record."""
    return record_kind(record) is not None


@register
class EntraIdParser(LineParser):
    """Parse Microsoft Entra ID sign-in, audit and risk-detection records (one per line).

    Args:
        log_source: Value for ``log_source``.
    """

    name = "entra_id"

    def __init__(self, *, log_source: str = "entra-id") -> None:
        self.log_source = log_source

    def parse_line(self, line: str, number: int, source: str) -> Event | None:
        record = load_json_object(line)
        if isinstance(record.get("cloudtrail_error"), str):  # from the record splitter
            raise ParseError(record["cloudtrail_error"][:200])
        kind = record_kind(record)
        if kind is None:
            raise ParseError("not an Entra ID sign-in, audit or risk-detection record")
        properties = _dict(record.get("properties"))
        body = {**record, **properties} if properties else record
        # When the record was logged, so that records stay in order; a risk detection's own
        # times (often hours after the activity) are kept in extra.
        when = _get(
            record,
            "time",
            "TimeGenerated",
            "activityDateTime",
            "createdDateTime",
            "detectedDateTime",
        )
        if not isinstance(when, str):
            raise ParseError("Entra ID record without a time")
        timestamp = parse_iso(when, "time")
        if kind == "signin":
            fields = _signin(body)
        elif kind == "audit":
            fields = _audit(body)
        else:
            fields = _risk(body)
        extra = fields.pop("extra")
        extra["entra_category"] = _text(record.get("category") or record.get("Type"), 64)
        extra["tenant_id"] = _text(_get(record, "tenantId", "AADTenantId"), 64)
        return Event.model_validate(
            {
                **fields,
                "id": event_id(self.log_source, timestamp, line, f"{source}:{number}"),
                "timestamp": timestamp,
                "log_source": self.log_source,
                "request_id": _text(_get(body, "correlationId"), 128),
                "raw": line,
                "extra": {k: v for k, v in extra.items() if v is not None},
            }
        )


def _signin(body: dict[str, Any]) -> dict[str, Any]:
    status = _dict(_get(body, "status"))
    code = _text(_get(status, "errorCode")) or _text(_get(body, "resultType"))
    success = code == "0"
    reason = _text(_get(status, "failureReason")) or _text(_get(body, "resultDescription"))
    device = _dict(_get(body, "deviceDetail"))
    location = _dict(_get(body, "location", "LocationDetails"))
    country = _text(_get(location, "countryOrRegion"), 8)
    if country is None and isinstance(body.get("Location"), str):
        country = _text(body["Location"], 8)
    return {
        "event": {
            "action": "auth.signin.success" if success else "auth.signin.failure",
            "category": "authentication",
            "outcome": "success" if success else "failure" if code else "unknown",
            "reason": None if success or reason is None else reason[:128],
        },
        "user": {
            "name": _text(_get(body, "userPrincipalName", "servicePrincipalName")),
            "id": _text(_get(body, "userId", "servicePrincipalId"), 64),
        },
        "source": {"ip": normalise_ip(_text(_get(body, "ipAddress", "callerIpAddress")))},
        "user_agent": _text(_get(body, "userAgent"), 1024),
        "extra": {
            "result_type": code,
            "result_description": reason,
            "app_display_name": _text(_get(body, "appDisplayName")),
            "app_id": _text(_get(body, "appId"), 64),
            "client_app": _text(_get(body, "clientAppUsed")),
            "resource_display_name": _text(_get(body, "resourceDisplayName")),
            "authentication_requirement": _text(_get(body, "authenticationRequirement")),
            "conditional_access_status": _text(_get(body, "conditionalAccessStatus")),
            "risk_state": _text(_get(body, "riskState")),
            "risk_level_during_signin": _text(_get(body, "riskLevelDuringSignIn")),
            "interactive": _flag(_get(body, "isInteractive")),
            "home_tenant_id": _text(_get(body, "homeTenantId"), 64),
            "resource_tenant_id": _text(_get(body, "resourceTenantId"), 64),
            "device_id": _text(_get(device, "deviceId"), 64),
            "device_trust_type": _text(_get(device, "trustType")),
            "device_compliant": _flag(_get(device, "isCompliant")),
            "device_os": _text(_get(device, "operatingSystem")),
            "device_browser": _text(_get(device, "browser")),
            "country": country,
        },
    }


def _initiator(value: object) -> tuple[str | None, str | None, str | None]:
    """The name, id and address of whoever started an audited activity."""
    initiator = _dict(value)
    user = _dict(initiator.get("user"))
    if user:
        return (
            _text(user.get("userPrincipalName")) or _text(user.get("displayName")),
            _text(user.get("id"), 64),
            _text(user.get("ipAddress"), 64),
        )
    app = _dict(initiator.get("app"))
    return (
        _text(app.get("displayName")) or _text(app.get("servicePrincipalName")),
        _text(app.get("servicePrincipalId"), 64) or _text(app.get("appId"), 64),
        None,
    )


def _audit(body: dict[str, Any]) -> dict[str, Any]:
    activity = _text(_get(body, "activityDisplayName", "operationName"))
    if activity is None:
        raise ParseError("Entra ID audit record without an activity")
    result = (_text(_get(body, "result", "resultType")) or "").lower()
    name, user_id, address = _initiator(_get(body, "initiatedBy"))
    targets = _get(body, "targetResources")
    first = _dict(targets[0]) if isinstance(targets, list) and targets else {}
    modified = first.get("modifiedProperties")
    changed = [
        text
        for item in (modified if isinstance(modified, list) else [])[:20]
        if (text := _text(_dict(item).get("displayName"), 64))
    ]
    return {
        "event": {
            "action": f"entra.audit.{_slug(activity)}",
            "category": "admin",
            "outcome": result if result in {"success", "failure"} else "unknown",
        },
        "user": {"name": name, "id": user_id},
        "source": {"ip": normalise_ip(address)},
        "extra": {
            "activity": activity,
            "audit_category": _text(_get(body, "category")),
            "logged_by_service": _text(_get(body, "loggedByService")),
            "operation_type": _text(_get(body, "operationType", "AADOperationType")),
            "result_reason": _text(_get(body, "resultReason")),
            "target_name": _text(first.get("displayName")),
            "target_type": _text(first.get("type"), 64),
            "target_upn": _text(first.get("userPrincipalName")),
            "modified_properties": ", ".join(changed)[:1024] or None,
        },
    }


def _risk(body: dict[str, Any]) -> dict[str, Any]:
    kind = _text(_get(body, "riskEventType"), 64)
    if kind is None:
        raise ParseError("Entra ID risk detection without a riskEventType")
    return {
        "event": {
            "action": f"entra.risk.{_slug(kind)}",
            "category": "authentication",
            "outcome": "unknown",
        },
        "user": {
            "name": _text(_get(body, "userPrincipalName")),
            "id": _text(_get(body, "userId"), 64),
        },
        "source": {"ip": normalise_ip(_text(_get(body, "ipAddress")))},
        "extra": {
            "risk_event_type": kind,
            "risk_level": _text(_get(body, "riskLevel")),
            "risk_state": _text(_get(body, "riskState")),
            "risk_detail": _text(_get(body, "riskDetail")),
            "detection_timing": _text(_get(body, "detectionTimingType")),
            "risk_source": _text(_get(body, "source")),
            "activity_time": _text(_get(body, "activityDateTime"), 40),
            "detected_time": _text(_get(body, "detectedDateTime"), 40),
        },
    }
