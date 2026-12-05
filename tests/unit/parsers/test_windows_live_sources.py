# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Events the live readers add (step 46): object access, Task Scheduler, Defender, power.

Synthetic event XML, as ``EvtRender`` writes it; field names follow Microsoft's templates.
"""

from collections.abc import Mapping
from datetime import datetime, timedelta

import pytest

from prohori.parsers.windows import WindowsRecord, to_event
from prohori.parsers.windows_security import WindowsSecurityParser
from prohori.schema import Event
from tests.unit.endpoint.sensor_fakes import T0, event_xml

SECURITY = "Microsoft-Windows-Security-Auditing"
TASKS = "Microsoft-Windows-TaskScheduler"
TASK_CHANNEL = "Microsoft-Windows-TaskScheduler/Operational"
DEFENDER = "Microsoft-Windows-Windows Defender"
DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"


def parse(
    provider: str,
    event_id: int,
    channel: str,
    data: Mapping[str, str] | None = None,
    *,
    time: datetime = T0,
) -> Event | None:
    xml = event_xml(
        provider=provider, event_id=event_id, channel=channel, record_id=7, time=time, data=data
    )
    return WindowsSecurityParser().parse_rendered(xml, f"{channel}:7")


def mapped(*args: object, **kwargs: object) -> Event:
    event = parse(*args, **kwargs)  # type: ignore[arg-type]
    assert event is not None
    return event


OBJECT = {
    "SubjectUserSid": "S-1-5-21-1-2-3-1001",
    "SubjectUserName": "alice",
    "SubjectDomainName": "PC01",
    "ObjectServer": "Security",
    "ObjectType": "File",
    "ObjectName": "C:\\Users\\alice\\AppData\\Local\\Browser\\User Data\\Default\\Login Data",
    "AccessList": "%%4416\n\t\t\t\t",
    "AccessMask": "0x1",
    "ProcessId": "0x1f40",
    "ProcessName": "C:\\Users\\alice\\Downloads\\tool.exe",
}


def test_object_access_to_a_file() -> None:
    event = mapped(SECURITY, 4663, "Security", OBJECT)
    assert event.event.action == "file.accessed"
    assert event.event.category.value == "file"
    assert event.file is not None
    assert event.file.name == "Login Data"
    assert event.process is not None
    assert event.process.pid == 8000
    assert event.process.name == "tool.exe"
    assert event.user.name == "alice"
    assert event.extra["access_mask"] == "0x1"
    assert event.extra["access_list"] == "%%4416"
    assert event.log_source == "windows-security"


def test_object_access_to_a_registry_key() -> None:
    data = {**OBJECT, "ObjectType": "Key", "ObjectName": "\\REGISTRY\\MACHINE\\SAM\\SAM"}
    event = mapped(SECURITY, 4663, "Security", data)
    assert event.event.action == "registry.accessed"
    assert event.registry is not None
    assert event.registry.path == "\\REGISTRY\\MACHINE\\SAM\\SAM"
    assert event.file is None


@pytest.mark.parametrize(
    ("event_id", "action", "user_field"),
    [
        (106, "windows.task.created", "UserContext"),
        (140, "windows.task.updated", "UserName"),
        (141, "windows.task.deleted", "UserName"),
    ],
)
def test_scheduled_tasks(event_id: int, action: str, user_field: str) -> None:
    data = {"TaskName": "\\Updater", user_field: "PC01\\alice"}
    event = mapped(TASKS, event_id, TASK_CHANNEL, data)
    assert event.event.action == action
    assert event.event.category.value == "process"
    assert event.log_source == "windows-taskscheduler"
    assert event.extra["task_name"] == "\\Updater"
    assert event.user.name == "PC01\\alice"


def test_a_defender_detection_names_the_threat_and_the_file() -> None:
    data = {
        "Threat Name": "Virus:DOS/EICAR_Test_File",
        "Threat ID": "2147519003",
        "Severity Name": "Severe",
        "Category Name": "Virus",
        "Path": "file:_C:\\Users\\alice\\Downloads\\eicar.com; process:_pid:1234,ProcessStart:1",
        "Detection User": "PC01\\alice",
        "Process Name": "C:\\Windows\\explorer.exe",
        "Action Name": "Quarantine",
        "Source Name": "Real-Time Protection",
    }
    event = mapped(DEFENDER, 1116, DEFENDER_CHANNEL, data)
    assert event.event.action == "defender.malware.detected"
    assert event.log_source == "windows-defender"
    assert event.file is not None
    assert event.file.path == "C:\\Users\\alice\\Downloads\\eicar.com"
    assert event.file.extension == "com"
    assert event.process is not None
    assert event.process.name == "explorer.exe"
    assert event.extra["threat_name"] == "Virus:DOS/EICAR_Test_File"
    assert event.extra["threat_severity"] == "Severe"
    assert event.user.name == "PC01\\alice"
    taken = mapped(DEFENDER, 1117, DEFENDER_CHANNEL, data)
    assert taken.event.action == "defender.malware.action_taken"
    assert taken.extra["defender_action"] == "Quarantine"


@pytest.mark.parametrize(
    ("event_id", "action"),
    [
        (5001, "defender.realtime.disabled"),
        (5010, "defender.scanning.disabled"),
        (5012, "defender.scanning.disabled"),
    ],
)
def test_defender_protection_switched_off(event_id: int, action: str) -> None:
    event = mapped(DEFENDER, event_id, DEFENDER_CHANNEL, {"Product Version": "4.18.1"})
    assert event.event.action == action
    assert event.event.category.value == "admin"
    assert event.extra["product_version"] == "4.18.1"


def test_a_defender_setting_change_keeps_old_and_new_values() -> None:
    data = {
        "Old Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\ = ",
        "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\x = 0",
    }
    event = mapped(DEFENDER, 5007, DEFENDER_CHANNEL, data)
    assert event.event.action == "defender.setting.changed"
    assert str(event.extra["new_value"]).endswith("C:\\x = 0")


@pytest.mark.parametrize(
    ("provider", "event_id", "state"),
    [
        ("Microsoft-Windows-Kernel-Power", 42, "sleep"),
        ("Microsoft-Windows-Kernel-Power", 107, "wake"),
        ("Microsoft-Windows-Kernel-General", 12, "startup"),
        ("Microsoft-Windows-Kernel-General", 13, "shutdown"),
    ],
)
def test_power_events(provider: str, event_id: int, state: str) -> None:
    event = mapped(provider, event_id, "System", {"TargetState": "4", "Reason": "0"})
    assert event.event.action == f"host.{state}"
    assert event.event.category.value == "host"
    assert event.power is not None
    assert event.power.state.value == state  # type: ignore[union-attr]
    assert event.log_source == "windows-system"
    assert ("target_state" in event.extra) == (event_id == 42)


def test_the_same_id_from_another_provider_is_not_mapped() -> None:
    assert parse("Microsoft-Windows-Something", 42, "System") is None
    assert parse(TASKS, 1116, TASK_CHANNEL) is None


def test_a_record_without_a_provider_is_matched_by_its_channel() -> None:
    def record(event_id: int, channel: str) -> WindowsRecord:
        return WindowsRecord(None, event_id, T0, "pc01", 1, channel, {"TaskName": "\\T"})

    event = to_event(record(106, TASK_CHANNEL), raw="x", position="p")
    assert event is not None
    assert event.event.action == "windows.task.created"
    assert to_event(record(106, "System"), raw="x", position="p") is None
    sleep = to_event(record(42, "System"), raw="x", position="p")
    assert sleep is not None
    assert sleep.event.action == "host.sleep"


def test_rendered_events_keep_their_time() -> None:
    event = mapped(TASKS, 106, TASK_CHANNEL, {"TaskName": "\\T"}, time=T0 + timedelta(seconds=1))
    assert event.timestamp == T0 + timedelta(seconds=1)
