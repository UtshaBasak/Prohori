# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Parser for Azure Activity Log records (control-plane operations on Azure resources), from 1.3.

Each line is one record, in either layout Microsoft documents:

* the **storage account / Event Hubs export** (``time``, ``resourceId``, ``operationName``,
  ``category``, ``resultType``, ``callerIpAddress``, ``identity.claims``, ...), also inside a
  ``{"records": [...]}`` file, which is split into one record per line when the file is opened;
* the **Log Analytics ``AzureActivity`` table** (``TimeGenerated``, ``OperationNameValue``,
  ``Caller``, ``CallerIpAddress``, ``ActivityStatusValue``, ``ResourceId``, ...).

Schemas: https://learn.microsoft.com/azure/azure-monitor/essentials/activity-log-schema and
https://learn.microsoft.com/azure/azure-monitor/reference/tables/azureactivity.

=======================================  ========================================================
Activity Log field                        Event field
=======================================  ========================================================
``time`` / ``TimeGenerated``              ``timestamp``
``operationName`` / ``OperationNameValue``  ``event.action`` (``azure.<provider>.<path>``, lower
                                          case), ``extra.operation_name`` as written
``resultType`` / ``ActivityStatusValue``  ``event.outcome`` (success, failure or unknown for a
                                          started or accepted operation)
``identity.claims`` upn / ``Caller``      ``user.name``; the object id in ``user.id``; an
                                          application's id in ``extra.app_id``
``callerIpAddress``                       ``source.ip``
``resourceId``                            ``extra.resource_id``; its subscription in
                                          ``cloud.account_id``
``category``                              ``extra.azure_category``
``correlationId``                         ``request_id``
=======================================  ========================================================
"""

import re
from typing import Any

from prohori.parsers.base import LineParser, ParseError
from prohori.parsers.network import parse_iso
from prohori.parsers.registry import register
from prohori.parsers.util import load_json_object, normalise_ip
from prohori.schema import Event
from prohori.schema.ids import event_id

_UPN = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"
_SPN = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/spn"
_OBJECT_ID = "http://schemas.microsoft.com/identity/claims/objectidentifier"
_SUBSCRIPTION_RE = re.compile(r"/subscriptions/([0-9a-fA-F-]{36})", re.IGNORECASE)
_GROUP_RE = re.compile(r"/resourceGroups/([^/]+)", re.IGNORECASE)
_NOT_ACTION_RE = re.compile(r"[^a-z0-9._]+")
_SUCCESS = frozenset({"success", "succeeded"})
_FAILURE = frozenset({"failure", "failed"})
_DENIED = frozenset({"authorizationfailed", "forbidden", "linkedauthorizationfailed"})


def _text(value: object) -> str | None:
    if isinstance(value, str):
        return value.strip() or None
    return None


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def action_name(operation: str) -> str:
    """``Microsoft.Compute/virtualMachines/write`` -> ``azure.compute.virtualmachines.write``."""
    text = operation.strip().lower().removeprefix("microsoft.")
    text = _NOT_ACTION_RE.sub("_", text.replace("/", ".")).strip("._")
    return f"azure.{text}"[:128].rstrip("._")


def is_azure_activity(record: dict[str, Any]) -> bool:
    """Whether ``record`` looks like an Activity Log record in either layout."""
    if isinstance(record.get("OperationNameValue"), str) and "TimeGenerated" in record:
        return True
    return (
        isinstance(record.get("operationName"), str)
        and isinstance(record.get("time"), str)
        and ("resourceId" in record or "callerIpAddress" in record)
    )


@register
class AzureActivityParser(LineParser):
    """Parse Azure Activity Log records (one per line) into events.

    Args:
        log_source: Value for ``log_source``.
    """

    name = "azure_activity"

    def __init__(self, *, log_source: str = "azure-activity") -> None:
        self.log_source = log_source

    def parse_line(self, line: str, number: int, source: str) -> Event | None:
        record = load_json_object(line)
        if isinstance(record.get("cloudtrail_error"), str):  # from the record splitter
            raise ParseError(record["cloudtrail_error"][:200])
        table = "OperationNameValue" in record
        when = record.get("TimeGenerated" if table else "time")
        operation = _text(record.get("OperationNameValue" if table else "operationName"))
        if not isinstance(when, str) or operation is None:
            raise ParseError("not an Azure Activity Log record: missing time or operation name")
        timestamp = parse_iso(when, "time")
        claims = _dict(
            record.get("Claims_d") if table else _dict(record.get("identity")).get("claims")
        )
        caller = _text(record.get("Caller"))
        name = _text(claims.get(_UPN)) or (caller if caller and "@" in caller else None)
        app_id = _text(claims.get("appid"))
        user_id = _text(claims.get(_OBJECT_ID)) or (
            caller if caller and "@" not in caller else None
        )
        resource = _text(record.get("ResourceId" if table else "resourceId")) or ""
        status = (_text(record.get("ActivityStatusValue" if table else "resultType")) or "").lower()
        substatus = (
            _text(record.get("ActivitySubstatusValue" if table else "resultSignature")) or ""
        )
        outcome = (
            "success" if status in _SUCCESS else "failure" if status in _FAILURE else "unknown"
        )
        reason = None
        if outcome == "failure":
            code = substatus.split(".", 1)[0].lower()
            reason = (
                "access_denied"
                if code in _DENIED or "forbidden" in substatus.lower()
                else (substatus or None)
            )
        address = _text(record.get("CallerIpAddress" if table else "callerIpAddress"))
        subscription = _text(record.get("SubscriptionId")) or (
            m.group(1).lower() if (m := _SUBSCRIPTION_RE.search(resource)) else None
        )
        provider = operation.split("/", 1)[0] if "/" in operation else None
        category = _text(record.get("CategoryValue" if table else "category"))
        group = m.group(1) if (m := _GROUP_RE.search(resource)) else None
        extra = {
            "operation_name": operation[:200],
            "resource_id": resource[:300] or None,
            "resource_group": group,
            "azure_category": category,
            "result_type": status or None,
            "result_signature": substatus[:120] or None,
            "app_id": app_id,
            "service_principal": _text(claims.get(_SPN)),
        }
        return Event.model_validate(
            {
                "id": event_id(self.log_source, timestamp, line, f"{source}:{number}"),
                "timestamp": timestamp,
                "log_source": self.log_source,
                "event": {
                    "action": action_name(operation),
                    "category": "cloud",
                    "outcome": outcome,
                    "reason": reason,
                },
                "source": {"ip": normalise_ip(address)},
                "user": {"name": name, "id": user_id},
                "request_id": _text(record.get("CorrelationId" if table else "correlationId")),
                "cloud": {
                    "provider": "azure",
                    "account_id": subscription,
                    "region": _text(record.get("location")),
                    "service": provider,
                },
                "raw": line,
                "extra": {key: value for key, value in extra.items() if value is not None},
            }
        )
