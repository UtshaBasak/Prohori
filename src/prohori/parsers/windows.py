# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Windows Security events -> common-schema events, independent of how they were exported.

Every input format (exported JSON, event XML, ``.evtx``, and later the live readers of step 46)
first builds a :class:`WindowsRecord`: the provider, the event id, the time, the computer and the
``EventData`` (or ``UserData``) values by name. :func:`to_event` then maps the record; nothing
here knows the input format.

The field names follow the event templates documented by Microsoft (Windows 10 / Server 2016 and
later; 4624 version 2). Templates only ever append fields, so older versions map too.

=====================  ====================================  ==============  =================
Event                  ``event.action``                      Category        Outcome
=====================  ====================================  ==============  =================
4624                   ``windows.logon.success``             authentication  success
4625                   ``windows.logon.failure``             authentication  failure
4634, 4647             ``windows.logoff``                    session         success
4672                   ``windows.logon.special_privileges``  authorization   success
4720                   ``windows.account.created``           account         success
4722                   ``windows.account.enabled``           account         success
4726                   ``windows.account.deleted``           account         success
4728, 4732, 4756       ``windows.group.member_added``        account         success
4740                   ``windows.account.locked_out``        authentication  failure
1102                   ``windows.log.cleared``               admin           success
4688                   ``process.created``                   process         success
4663                   ``file.accessed``, ``registry.        file, registry  success
                       accessed``
=====================  ====================================  ==============  =================

4663 (an object was accessed, from 1.3) is ``registry.accessed`` with ``registry.path`` when the
object is a registry key, otherwise ``file.accessed`` with ``file.*``; the accessing program is in
``process.*`` and the access in ``extra.access_mask`` and ``extra.access_list``.

From 1.3, two more sources, each with a log source of its own:

* **PowerShell** (provider ``Microsoft-Windows-PowerShell``, log source ``windows-powershell``):
  4104 script block logging (``powershell.script_block``, the text in ``script.text``) and 4103
  module logging (``powershell.module``, the payload in ``script.text``), category ``process``.
  PowerShell 7 writes the same events under the provider ``PowerShellCore`` (from 1.10).
* **The System log** (log source ``windows-system``): 7045 from the Service Control Manager, a
  service was installed (``windows.service.installed``, category ``process``), and 104 from
  ``Microsoft-Windows-Eventlog``, a log other than Security was cleared (``windows.log.cleared``,
  category ``admin``, the log in ``extra.cleared_log``).

From 1.3 too, for the live readers of step 46:

* **Task Scheduler** (provider ``Microsoft-Windows-TaskScheduler``, log source
  ``windows-taskscheduler``): 106 ``windows.task.created``, 140 ``windows.task.updated`` and
  141 ``windows.task.deleted``, category ``process``; the task in ``extra.task_name``.
* **Microsoft Defender** (provider ``Microsoft-Windows-Windows Defender``, log source
  ``windows-defender``): 1116 ``defender.malware.detected`` and 1117
  ``defender.malware.action_taken`` (category ``file``, the threat in ``extra.threat_name``,
  the first file in ``file.*``), 5001 ``defender.realtime.disabled``, 5007
  ``defender.setting.changed``, 5010 and 5012 ``defender.scanning.disabled`` (category
  ``admin``).
* **Power, in the System log**: 42 from ``Microsoft-Windows-Kernel-Power`` (``host.sleep``),
  107 from the same provider (``host.wake``), 12 and 13 from ``Microsoft-Windows-Kernel-General``
  (``host.startup``, ``host.shutdown``); category ``host``, with ``power.state``.

From 1.10, for ``prohori check-pc`` only (no live reader):

* **WMI** (provider ``Microsoft-Windows-WMI-Activity``, log source ``windows-wmi``): 5861, a command
  was bound to an event of Windows for good (``windows.wmi.subscribed``, category ``process``).
* **Remote Desktop** (provider ``Microsoft-Windows-TerminalServices-LocalSessionManager``, log
  source ``windows-remote-desktop``): 21 a session began and 25 it was taken up again
  (``windows.session.started``, ``.resumed``, category ``session``), with ``source.ip`` when it
  came from another machine.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime

from prohori.parsers.base import ParseError, sanitize
from prohori.parsers.sysmon import (
    SYSMON_EVENT_IDS as SYSMON_EVENT_IDS,
)
from prohori.parsers.sysmon import (
    SYSMON_PROVIDER,
    base_name,
    file_extension,
    sysmon_fields,
)
from prohori.parsers.util import normalise_host, normalise_ip
from prohori.schema import Event, event_id

SECURITY_PROVIDER = "Microsoft-Windows-Security-Auditing"
EVENTLOG_PROVIDER = "Microsoft-Windows-Eventlog"
POWERSHELL_PROVIDER = "Microsoft-Windows-PowerShell"
#: PowerShell 7 keeps a log of its own, with the same events.
POWERSHELL7_PROVIDER = "PowerShellCore"
SERVICE_PROVIDER = "Service Control Manager"
TASK_PROVIDER = "Microsoft-Windows-TaskScheduler"
DEFENDER_PROVIDER = "Microsoft-Windows-Windows Defender"
KERNEL_POWER_PROVIDER = "Microsoft-Windows-Kernel-Power"
KERNEL_GENERAL_PROVIDER = "Microsoft-Windows-Kernel-General"
WMI_PROVIDER = "Microsoft-Windows-WMI-Activity"
SESSION_PROVIDER = "Microsoft-Windows-TerminalServices-LocalSessionManager"

SYSTEM_CHANNEL = "System"
WMI_CHANNEL = f"{WMI_PROVIDER}/Operational"
SESSION_CHANNEL = f"{SESSION_PROVIDER}/Operational"
TASK_CHANNEL = "Microsoft-Windows-TaskScheduler/Operational"
DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
POWERSHELL_CHANNEL = "Microsoft-Windows-PowerShell/Operational"
POWERSHELL7_CHANNEL = "PowerShellCore/Operational"

#: Events of other logs than Security (from 1.3): (provider, event id) -> (action, category).
OTHER_EVENTS: Mapping[tuple[str, int], tuple[str, str]] = {
    (POWERSHELL_PROVIDER, 4104): ("powershell.script_block", "process"),
    (POWERSHELL_PROVIDER, 4103): ("powershell.module", "process"),
    (POWERSHELL7_PROVIDER, 4104): ("powershell.script_block", "process"),
    (POWERSHELL7_PROVIDER, 4103): ("powershell.module", "process"),
    (SERVICE_PROVIDER, 7045): ("windows.service.installed", "process"),
    (EVENTLOG_PROVIDER, 104): ("windows.log.cleared", "admin"),
    (TASK_PROVIDER, 106): ("windows.task.created", "process"),
    (TASK_PROVIDER, 140): ("windows.task.updated", "process"),
    (TASK_PROVIDER, 141): ("windows.task.deleted", "process"),
    (DEFENDER_PROVIDER, 1116): ("defender.malware.detected", "file"),
    (DEFENDER_PROVIDER, 1117): ("defender.malware.action_taken", "file"),
    (DEFENDER_PROVIDER, 5001): ("defender.realtime.disabled", "admin"),
    (DEFENDER_PROVIDER, 5007): ("defender.setting.changed", "admin"),
    (DEFENDER_PROVIDER, 5010): ("defender.scanning.disabled", "admin"),
    (DEFENDER_PROVIDER, 5012): ("defender.scanning.disabled", "admin"),
    (WMI_PROVIDER, 5861): ("windows.wmi.subscribed", "process"),
    (SESSION_PROVIDER, 21): ("windows.session.started", "session"),
    (SESSION_PROVIDER, 25): ("windows.session.resumed", "session"),
    (KERNEL_POWER_PROVIDER, 42): ("host.sleep", "host"),
    (KERNEL_POWER_PROVIDER, 107): ("host.wake", "host"),
    (KERNEL_GENERAL_PROVIDER, 12): ("host.startup", "host"),
    (KERNEL_GENERAL_PROVIDER, 13): ("host.shutdown", "host"),
}
#: Event ids of :data:`OTHER_EVENTS`.
OTHER_EVENT_IDS = frozenset(number for _provider, number in OTHER_EVENTS)
#: The channel each provider of :data:`OTHER_EVENTS` writes to, for records that name only
#: the channel (lower case).
PROVIDER_CHANNELS: Mapping[str, str] = {
    POWERSHELL_PROVIDER: POWERSHELL_CHANNEL.lower(),
    POWERSHELL7_PROVIDER: POWERSHELL7_CHANNEL.lower(),
    SERVICE_PROVIDER: SYSTEM_CHANNEL.lower(),
    EVENTLOG_PROVIDER: SYSTEM_CHANNEL.lower(),
    TASK_PROVIDER: TASK_CHANNEL.lower(),
    DEFENDER_PROVIDER: DEFENDER_CHANNEL.lower(),
    WMI_PROVIDER: WMI_CHANNEL.lower(),
    SESSION_PROVIDER: SESSION_CHANNEL.lower(),
    KERNEL_POWER_PROVIDER: SYSTEM_CHANNEL.lower(),
    KERNEL_GENERAL_PROVIDER: SYSTEM_CHANNEL.lower(),
}
#: The log source of each provider's events.
PROVIDER_LOG_SOURCES: Mapping[str, str] = {
    POWERSHELL_PROVIDER: "windows-powershell",
    POWERSHELL7_PROVIDER: "windows-powershell",
    SERVICE_PROVIDER: "windows-system",
    EVENTLOG_PROVIDER: "windows-system",
    TASK_PROVIDER: "windows-taskscheduler",
    DEFENDER_PROVIDER: "windows-defender",
    WMI_PROVIDER: "windows-wmi",
    SESSION_PROVIDER: "windows-remote-desktop",
    KERNEL_POWER_PROVIDER: "windows-system",
    KERNEL_GENERAL_PROVIDER: "windows-system",
}

#: Field names in template order, for formats that give values by position only
#: (``Get-WinEvent`` objects' ``Properties``). 4728 and 4756 share 4732's template.
_GROUP_MEMBER = (
    "MemberName",
    "MemberSid",
    "TargetUserName",
    "TargetDomainName",
    "TargetSid",
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
    "PrivilegeList",
)
_TARGET_ACCOUNT = (
    "TargetUserName",
    "TargetDomainName",
    "TargetSid",
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
)
TEMPLATES: Mapping[int, tuple[str, ...]] = {
    4663: (
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
        "ObjectServer",
        "ObjectType",
        "ObjectName",
        "HandleId",
        "AccessList",
        "AccessMask",
        "ProcessId",
        "ProcessName",
        "ResourceAttributes",
    ),
    106: ("TaskName", "UserContext"),
    140: ("TaskName", "UserName"),
    141: ("TaskName", "UserName"),
    4104: ("MessageNumber", "MessageTotal", "ScriptBlockText", "ScriptBlockId", "Path"),
    4103: ("ContextInfo", "UserData", "Payload"),
    7045: ("ServiceName", "ImagePath", "ServiceType", "StartType", "AccountName"),
    4624: (
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
        "TargetUserSid",
        "TargetUserName",
        "TargetDomainName",
        "TargetLogonId",
        "LogonType",
        "LogonProcessName",
        "AuthenticationPackageName",
        "WorkstationName",
        "LogonGuid",
        "TransmittedServices",
        "LmPackageName",
        "KeyLength",
        "ProcessId",
        "ProcessName",
        "IpAddress",
        "IpPort",
        "ImpersonationLevel",
        "RestrictedAdminMode",
        "TargetOutboundUserName",
        "TargetOutboundDomainName",
        "VirtualAccount",
        "TargetLinkedLogonId",
        "ElevatedToken",
    ),
    4625: (
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
        "TargetUserSid",
        "TargetUserName",
        "TargetDomainName",
        "Status",
        "FailureReason",
        "SubStatus",
        "LogonType",
        "LogonProcessName",
        "AuthenticationPackageName",
        "WorkstationName",
        "TransmittedServices",
        "LmPackageName",
        "KeyLength",
        "ProcessId",
        "ProcessName",
        "IpAddress",
        "IpPort",
    ),
    4634: ("TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType"),
    4647: ("TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId"),
    4672: (
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
        "PrivilegeList",
    ),
    4720: (*_TARGET_ACCOUNT, "PrivilegeList", "SamAccountName", "DisplayName", "UserPrincipalName"),
    4722: _TARGET_ACCOUNT,
    4726: (*_TARGET_ACCOUNT, "PrivilegeList"),
    4728: _GROUP_MEMBER,
    4732: _GROUP_MEMBER,
    4756: _GROUP_MEMBER,
    4740: _TARGET_ACCOUNT,
    1102: ("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId"),
    4688: (
        "SubjectUserSid",
        "SubjectUserName",
        "SubjectDomainName",
        "SubjectLogonId",
        "NewProcessId",
        "NewProcessName",
        "TokenElevationType",
        "ProcessId",
        "CommandLine",
        "TargetUserSid",
        "TargetUserName",
        "TargetDomainName",
        "TargetLogonId",
        "ParentProcessName",
        "MandatoryLabel",
    ),
}

LOGON_TYPES: Mapping[int, str] = {
    0: "system",
    2: "interactive",
    3: "network",
    4: "batch",
    5: "service",
    7: "unlock",
    8: "network_cleartext",
    9: "new_credentials",
    10: "remote_interactive",
    11: "cached_interactive",
    12: "cached_remote_interactive",
    13: "cached_unlock",
}

#: NTSTATUS codes of failed sign-ins (4625 ``Status`` / ``SubStatus``) -> ``event.reason``.
FAILURE_REASONS: Mapping[str, str] = {
    "0xc0000064": "unknown_user",
    "0xc000006a": "bad_password",
    "0xc0000234": "locked",
    "0xc0000072": "disabled",
    "0xc0000193": "expired",
    "0xc0000071": "password_expired",
    "0xc0000224": "password_must_change",
    "0xc000006f": "outside_hours",
    "0xc0000070": "workstation_restriction",
    "0xc000015b": "logon_type_not_granted",
    "0xc0000413": "authentication_firewall",
}

_GROUP_SCOPE = {4728: "global", 4732: "local", 4756: "universal"}
#: Values Windows writes for "nobody" or "no address".
_EMPTY = {"", "-", "%%1793", "S-1-0-0", "NULL SID"}

_ACTIONS: Mapping[int, tuple[str, str, str]] = {
    4624: ("windows.logon.success", "authentication", "success"),
    4625: ("windows.logon.failure", "authentication", "failure"),
    4634: ("windows.logoff", "session", "success"),
    4647: ("windows.logoff", "session", "success"),
    4672: ("windows.logon.special_privileges", "authorization", "success"),
    4720: ("windows.account.created", "account", "success"),
    4722: ("windows.account.enabled", "account", "success"),
    4726: ("windows.account.deleted", "account", "success"),
    # Windows audits group membership under Account Management, so these are account changes,
    # not admin actions (PRH-ADMIN-002 would otherwise flag every new account's automatic
    # addition to "Users" at night).
    4728: ("windows.group.member_added", "account", "success"),
    4732: ("windows.group.member_added", "account", "success"),
    4756: ("windows.group.member_added", "account", "success"),
    4740: ("windows.account.locked_out", "authentication", "failure"),
    1102: ("windows.log.cleared", "admin", "success"),
    4688: ("process.created", "process", "success"),
    4663: ("file.accessed", "file", "success"),
}

#: Event ids :func:`to_event` maps (others are skipped).
SUPPORTED_EVENT_IDS = frozenset(_ACTIONS)

#: Most named values kept from one record (a hostile export could list thousands).
MAX_FIELDS = 128


@dataclass(frozen=True)
class WindowsRecord:
    """One Windows event, whatever format it came in."""

    provider: str | None
    event_id: int
    timestamp: datetime
    computer: str | None = None
    record_id: int | None = None
    channel: str | None = None
    data: Mapping[str, str] = field(default_factory=dict)


def positional(event_id: int, values: list[object]) -> dict[str, str]:
    """Name values given by position (``Get-WinEvent`` ``Properties``) by the event's template."""
    names = TEMPLATES.get(event_id, ())
    return {
        name: text
        for name, value in zip(names, values, strict=False)
        if (text := scalar_text(value)) is not None
    }


def scalar_text(value: object) -> str | None:
    """A data value as text; containers are not values (``None``)."""
    if value is None or isinstance(value, dict | list):
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return sanitize(str(value))


def _value(data: Mapping[str, str], name: str) -> str | None:
    value = data.get(name)
    if value is None:
        return None
    value = value.strip()
    return None if value in _EMPTY else value


def _int(data: Mapping[str, str], name: str) -> int | None:
    value = _value(data, name)
    if value is None:
        return None
    try:
        return int(value, 16) if value.lower().startswith("0x") else int(value)
    except ValueError:
        raise ParseError(f"{name} is not a number: {value[:40]!r}") from None


def _reason(data: Mapping[str, str]) -> str:
    status = (_value(data, "Status") or "").lower()
    sub = (_value(data, "SubStatus") or "").lower()
    # 0xC000006D ("bad user name or authentication information") is refined by the SubStatus.
    for code in (sub, status) if status == "0xc000006d" or status == "" else (status, sub):
        if code in FAILURE_REASONS:
            return FAILURE_REASONS[code]
    return "auth_failed"


#: Sysmon for Linux's provider (from 1.3): the same event ids and fields as on Windows.
LINUX_SYSMON_PROVIDER = "Linux-Sysmon"


def is_sysmon(provider: str | None, channel: str | None) -> bool:
    """Whether a record comes from Sysmon (by provider, or by channel when there is none)."""
    if provider is not None:
        return provider in {SYSMON_PROVIDER, LINUX_SYSMON_PROVIDER}
    return channel is not None and channel.startswith((SYSMON_PROVIDER, LINUX_SYSMON_PROVIDER))


def is_supported(event_id: int, provider: str | None, channel: str | None) -> bool:
    """Whether :func:`to_event` maps this event id from this source."""
    if is_sysmon(provider, channel):
        return event_id in SYSMON_EVENT_IDS
    return event_id in SUPPORTED_EVENT_IDS or event_id in OTHER_EVENT_IDS


def _other_source(record: "WindowsRecord") -> tuple[str, str, str] | None:
    """``(provider, action, category)`` of an event of another log than Security, or ``None``.

    A record that names no provider is matched by its channel.
    """
    if record.provider is not None:
        found = OTHER_EVENTS.get((record.provider, record.event_id))
        return (record.provider, *found) if found is not None else None
    channel = (record.channel or "").lower()
    for (provider, number), (action, category) in OTHER_EVENTS.items():
        if number != record.event_id:
            continue
        expected = PROVIDER_CHANNELS[provider]
        if channel == expected or (provider == POWERSHELL_PROVIDER and "powershell" in channel):
            return provider, action, category
    return None


def to_event(
    record: WindowsRecord,
    *,
    raw: str,
    position: str,
    log_source: str = "windows-security",
    sysmon_log_source: str = "sysmon",
    powershell_log_source: str = "windows-powershell",
    system_log_source: str = "windows-system",
) -> Event | None:
    """Map one record to an event; ``None`` for an event id or provider that is not mapped."""
    if is_sysmon(record.provider, record.channel):
        return _sysmon_event(record, raw=raw, position=position, log_source=sysmon_log_source)
    other = _other_source(record)
    if other is not None:
        source = PROVIDER_LOG_SOURCES[other[0]]
        if other[0] in {POWERSHELL_PROVIDER, POWERSHELL7_PROVIDER}:
            source = powershell_log_source
        elif source == "windows-system":
            source = system_log_source
        return _other_event(record, other, raw=raw, position=position, log_source=source)
    mapping = _ACTIONS.get(record.event_id)
    if mapping is None:
        return None
    expected = EVENTLOG_PROVIDER if record.event_id == 1102 else SECURITY_PROVIDER
    if record.provider is not None and record.provider != expected:
        return None
    action, category, outcome = mapping
    data = dict(list(record.data.items())[:MAX_FIELDS])
    extra: dict[str, object] = {
        "event_id": record.event_id,
        "record_id": record.record_id,
        "channel": record.channel,
    }
    user_name = user_sid = ip_text = None
    reason: str | None = None
    if record.event_id in {4624, 4625, 4634, 4647}:
        user_name, user_sid = _value(data, "TargetUserName"), _value(data, "TargetUserSid")
        logon_type = _int(data, "LogonType")
        extra.update(
            {
                "target_domain": _value(data, "TargetDomainName"),
                "logon_type": logon_type,
                "logon_type_name": LOGON_TYPES.get(logon_type) if logon_type is not None else None,
                "logon_id": _value(data, "TargetLogonId"),
                "workstation": _value(data, "WorkstationName"),
                "logon_process": _value(data, "LogonProcessName"),
                "auth_package": _value(data, "AuthenticationPackageName"),
                "process_name": _value(data, "ProcessName"),
                "source_port": _int(data, "IpPort") or None,
            }
        )
        ip_text = _value(data, "IpAddress")
        if record.event_id == 4625:
            reason = _reason(data)
            extra["status"] = _value(data, "Status")
            extra["sub_status"] = _value(data, "SubStatus")
        if record.event_id == 4647:
            extra["user_initiated"] = True
    elif record.event_id in {4720, 4722, 4726, 4740}:
        user_name, user_sid = _value(data, "TargetUserName"), _value(data, "TargetSid")
        extra.update(
            {
                "target_domain": _value(data, "TargetDomainName"),
                "subject_user": _value(data, "SubjectUserName"),
                "subject_domain": _value(data, "SubjectDomainName"),
            }
        )
        if record.event_id == 4740:
            reason = "locked"
            # In 4740 the "domain" field holds the computer the failed sign-ins came from.
            extra["caller_computer"] = extra.pop("target_domain")
    elif record.event_id in _GROUP_SCOPE:
        user_name, user_sid = _value(data, "SubjectUserName"), _value(data, "SubjectUserSid")
        extra.update(
            {
                "subject_domain": _value(data, "SubjectDomainName"),
                "group_name": _value(data, "TargetUserName"),
                "group_domain": _value(data, "TargetDomainName"),
                "group_sid": _value(data, "TargetSid"),
                "group_scope": _GROUP_SCOPE[record.event_id],
                "member_name": _value(data, "MemberName"),
                "member_sid": _value(data, "MemberSid"),
            }
        )
    elif record.event_id == 4688:
        return _process_created(record, data, extra, raw, position, log_source)
    elif record.event_id == 4663:
        return _object_accessed(record, data, extra, raw, position, log_source)
    else:  # 4672, 1102: the subject did it
        user_name, user_sid = _value(data, "SubjectUserName"), _value(data, "SubjectUserSid")
        extra["subject_domain"] = _value(data, "SubjectDomainName")
        if record.event_id == 4672:
            privileges = _value(data, "PrivilegeList")
            extra["privileges"] = " ".join(privileges.split()) if privileges else None
    ip = normalise_ip(ip_text)
    if ip_text and ip is None:
        extra["source_host"] = ip_text
    computer = _value({"c": record.computer or ""}, "c")
    return Event.model_validate(
        {
            "id": event_id(log_source, record.timestamp, raw, position),
            "timestamp": record.timestamp,
            "log_source": log_source,
            "event": {
                "action": action,
                "category": category,
                "outcome": outcome,
                "reason": reason,
            },
            "source": {"ip": ip, "host": None if ip else normalise_host(ip_text)},
            "user": {"name": user_name, "id": user_sid},
            "host": computer.lower() if computer else None,
            "raw": raw,
            "extra": {key: value for key, value in extra.items() if value is not None},
        }
    )


#: 4688 ``MandatoryLabel`` -> integrity level.
_LABELS = {
    "S-1-16-4096": "low",
    "S-1-16-8192": "medium",
    "S-1-16-8448": "medium",
    "S-1-16-12288": "high",
    "S-1-16-16384": "system",
}
#: 4688 ``TokenElevationType``.
_ELEVATION = {"%%1936": "full", "%%1937": "elevated", "%%1938": "limited"}


def _process_created(
    record: WindowsRecord,
    data: Mapping[str, str],
    extra: dict[str, object],
    raw: str,
    position: str,
    log_source: str,
) -> Event:
    """4688 (a new process), with the same ``process.*`` fields as Sysmon event 1."""
    image, parent = _value(data, "NewProcessName"), _value(data, "ParentProcessName")
    label = _value(data, "MandatoryLabel")
    extra.update(
        {
            "subject_domain": _value(data, "SubjectDomainName"),
            "elevation_type": _ELEVATION.get(_value(data, "TokenElevationType") or ""),
            "target_user": _value(data, "TargetUserName"),
        }
    )
    return _build(
        record,
        raw=raw,
        position=position,
        log_source=log_source,
        event={"action": "process.created", "category": "process", "outcome": "success"},
        user={"name": _value(data, "SubjectUserName"), "id": _value(data, "SubjectUserSid")},
        extra=extra,
        process={
            "pid": _int(data, "NewProcessId"),
            "name": base_name(image),
            "executable": image,
            "command_line": _value(data, "CommandLine"),
            "integrity_level": _LABELS.get(label or ""),
            "parent": {
                "pid": _int(data, "ProcessId"),
                "name": base_name(parent),
                "executable": parent,
            },
        },
    )


def _object_accessed(
    record: WindowsRecord,
    data: Mapping[str, str],
    extra: dict[str, object],
    raw: str,
    position: str,
    log_source: str,
) -> Event:
    """4663 (an object was accessed): a file or folder, or a registry key."""
    name, kind = _value(data, "ObjectName"), _value(data, "ObjectType")
    program = _value(data, "ProcessName")
    access = _value(data, "AccessList")
    extra.update(
        {
            "subject_domain": _value(data, "SubjectDomainName"),
            "object_type": kind,
            "access_mask": _value(data, "AccessMask"),
            "access_list": " ".join(access.split()) if access else None,
        }
    )
    fields: dict[str, object]
    if (kind or "").lower() == "key":
        event = {"action": "registry.accessed", "category": "registry", "outcome": "success"}
        fields = {"registry": {"path": name}}
    else:
        event = {"action": "file.accessed", "category": "file", "outcome": "success"}
        fields = {"file": _file(name)}
    return _build(
        record,
        raw=raw,
        position=position,
        log_source=log_source,
        event=event,
        user={"name": _value(data, "SubjectUserName"), "id": _value(data, "SubjectUserSid")},
        extra=extra,
        process={"pid": _int(data, "ProcessId"), "name": base_name(program), "executable": program},
        **fields,
    )


def _file(path: str | None) -> dict[str, object]:
    return {"path": path, "name": base_name(path), "extension": file_extension(path)}


#: Longest script text kept (the ``script.text`` field's limit).
MAX_SCRIPT = 8192


#: What a WMI subscription does, among the many values Windows writes down with it.
_WMI_COMMAND = re.compile(
    r'\b(?:CommandLineTemplate|ExecutablePath|ScriptText|ScriptFileName) = "((?:[^"\\]|\\.)+)"'
)


def _other_event(
    record: WindowsRecord,
    mapping: tuple[str, str, str],
    *,
    raw: str,
    position: str,
    log_source: str,
) -> Event:
    """An event of another log than Security (see :data:`OTHER_EVENTS`)."""
    provider, action, category = mapping
    data = dict(list(record.data.items())[:MAX_FIELDS])
    extra: dict[str, object] = {
        "event_id": record.event_id,
        "record_id": record.record_id,
        "channel": record.channel,
        "provider": record.provider or provider,
    }
    fields: dict[str, object] = {}
    user: dict[str, object] = {}
    if record.event_id == 4104:
        text = data.get("ScriptBlockText") or ""
        fields["script"] = {
            "text": text[:MAX_SCRIPT] or None,
            "block_id": _value(data, "ScriptBlockId"),
            "part": _int(data, "MessageNumber"),
            "parts": _int(data, "MessageTotal"),
            "path": _value(data, "Path"),
        }
        if len(text) > MAX_SCRIPT:
            extra["script_cut"] = True
    elif record.event_id == 4103:
        payload = data.get("Payload") or ""
        context = data.get("ContextInfo") or ""
        fields["script"] = {"text": payload[:MAX_SCRIPT] or None}
        extra["context_info"] = " ".join(context.split())[:1024] or None
        user["name"] = _context_user(context)
    elif record.event_id == 7045:
        extra.update(
            {
                "service_name": _value(data, "ServiceName"),
                "service_image": _value(data, "ImagePath"),
                "service_type": _value(data, "ServiceType"),
                "start_type": _value(data, "StartType"),
                "service_account": _value(data, "AccountName"),
            }
        )
    elif provider == TASK_PROVIDER:
        user = {"name": _value(data, "UserContext") or _value(data, "UserName")}
        extra["task_name"] = _value(data, "TaskName")
    elif provider == DEFENDER_PROVIDER:
        user, more = _defender(record.event_id, data, fields)
        extra.update(more)
    elif provider == WMI_PROVIDER:
        cause = " ".join((data.get("PossibleCause") or "").split())
        command = _WMI_COMMAND.search(cause)
        extra.update(
            {
                "wmi_filter": _value(data, "ESS"),
                "wmi_consumer": _value(data, "CONSUMER"),
                "wmi_command": command[1][:512] if command else None,
                "wmi_binding": cause[:2048] or None,
            }
        )
    elif provider == SESSION_PROVIDER:
        user = {"name": _value(data, "User")}
        extra["session_id"] = _value(data, "SessionID")
        address = _value(data, "Address")
        if address and address.upper() != "LOCAL":  # "LOCAL" is somebody at the PC itself
            fields["source"] = {"ip": normalise_ip(address)}
    elif category == "host":
        state = action.removeprefix("host.")
        fields["power"] = {"state": state}
        if record.event_id == 42:
            extra["target_state"] = _value(data, "TargetState")
            extra["sleep_reason"] = _value(data, "Reason")
    else:  # 104: a log was cleared
        user = {"name": _value(data, "SubjectUserName")}
        extra.update(
            {
                "subject_domain": _value(data, "SubjectDomainName"),
                "cleared_log": _value(data, "Channel"),
            }
        )
    return _build(
        record,
        raw=raw,
        position=position,
        log_source=log_source,
        event={"action": action, "category": category, "outcome": "success"},
        user=user,
        extra=extra,
        **fields,
    )


#: Defender writes the files of a detection as ``file:_C:\\path; process:_pid:123, ...``.
_DEFENDER_FILE_RE = re.compile(r"(?:^|;\s*)file:_([^;]+)", re.IGNORECASE)


def _defender(
    event_id: int, data: Mapping[str, str], fields: dict[str, object]
) -> tuple[dict[str, object], dict[str, object]]:
    """The user and extra values of a Defender event; ``file.*`` goes into ``fields``."""
    if event_id in {1116, 1117}:
        found = _DEFENDER_FILE_RE.search(data.get("Path") or "")
        path = found.group(1).strip() if found else None
        if path:
            fields["file"] = _file(path)
        program = _value(data, "Process Name")
        if program:
            fields["process"] = {"name": base_name(program), "executable": program}
        return {"name": _value(data, "Detection User")}, {
            "threat_name": _value(data, "Threat Name"),
            "threat_id": _value(data, "Threat ID"),
            "threat_severity": _value(data, "Severity Name"),
            "threat_category": _value(data, "Category Name"),
            "defender_action": _value(data, "Action Name"),
            "detection_source": _value(data, "Source Name"),
        }
    if event_id == 5007:
        return {}, {
            "old_value": (_value(data, "Old Value") or "")[:512] or None,
            "new_value": (_value(data, "New Value") or "")[:512] or None,
        }
    return {}, {"product_version": _value(data, "Product Version")}


def _context_user(context: str) -> str | None:
    """The ``User =`` entry (``DOMAIN`` and name) of a 4103 event's ``ContextInfo``."""
    match = _CONTEXT_USER_RE.search(context)
    return match.group(1) if match else None


_CONTEXT_USER_RE = re.compile(r"(?:^|\s)User\s*=\s*(\S+)", re.IGNORECASE)


def _sysmon_event(record: WindowsRecord, *, raw: str, position: str, log_source: str) -> Event:
    data = dict(list(record.data.items())[:MAX_FIELDS])
    fields = sysmon_fields(record.event_id, data)
    source_ip = normalise_ip(fields.pop("source_ip", None))
    extra = {
        "event_id": record.event_id,
        "record_id": record.record_id,
        "channel": record.channel,
        **fields.pop("extra"),
    }
    return _build(
        record,
        raw=raw,
        position=position,
        log_source=log_source,
        user={"name": fields.pop("user_name")},
        source={"ip": source_ip},
        extra=extra,
        **fields,
    )


def _build(
    record: WindowsRecord,
    *,
    raw: str,
    position: str,
    log_source: str,
    extra: dict[str, object],
    **fields: object,
) -> Event:
    computer = _value({"c": record.computer or ""}, "c")
    return Event.model_validate(
        {
            "id": event_id(log_source, record.timestamp, raw, position),
            "timestamp": record.timestamp,
            "log_source": log_source,
            "host": computer.lower() if computer else None,
            "raw": raw,
            "extra": {key: value for key, value in extra.items() if value is not None},
            **fields,
        }
    )
