# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""FakeOS: the interface semantics endpoint code relies on, and the events it reports."""

from datetime import timedelta

import pytest

from prohori.endpoint.os import (
    DEFAULT_START,
    FIREWALL_GROUP,
    Call,
    Device,
    Direction,
    FakeOS,
    FirewallRule,
    NotPermittedError,
    OperatingSystem,
    PathError,
    ProcessChangedError,
    ProcessNotFoundError,
    ProcessRef,
)
from prohori.endpoint.policy import never_touch_reason
from prohori.rules import RuleEngine, builtin_rules_dir, load_rules
from prohori.schema import PowerState

TOOL = "C:\\Users\\me\\Downloads\\tool.exe"


def test_fake_os_is_an_operating_system() -> None:
    machine: OperatingSystem = FakeOS()
    assert isinstance(machine, OperatingSystem)


def test_boot_processes_are_all_never_touch() -> None:
    machine = FakeOS()
    entries = machine.processes()
    assert [e.pid for e in entries] == sorted(e.pid for e in entries)
    names = {e.name for e in entries}
    assert {"System", "lsass.exe", "explorer.exe", "MsMpEng.exe"} <= names
    for entry in entries:
        entities = {"process.name": entry.name, "process.pid": str(entry.pid)}
        assert never_touch_reason(entities) is not None, entry.name


def test_clock_moves_only_when_told() -> None:
    machine = FakeOS()
    assert machine.now() == DEFAULT_START
    assert machine.advance(1.5) == DEFAULT_START + timedelta(seconds=1.5)
    assert machine.advance(milliseconds=20) == DEFAULT_START + timedelta(seconds=1.52)
    with pytest.raises(ValueError, match="forward"):
        machine.advance(-1)


def test_suspend_and_resume_are_idempotent() -> None:
    machine = FakeOS()
    tool = machine.start_process(TOOL)
    machine.suspend_process(tool.ref)
    machine.suspend_process(tool.ref)
    process = machine.process(tool.pid)
    assert process is not None
    assert process.suspended
    machine.resume_process(tool.ref)
    machine.resume_process(tool.ref)
    process = machine.process(tool.pid)
    assert process is not None
    assert not process.suspended


def test_unknown_pid_is_refused() -> None:
    machine = FakeOS()
    with pytest.raises(ProcessNotFoundError):
        machine.suspend_process(ProcessRef(99_996, DEFAULT_START))


def test_a_reused_pid_is_never_mistaken_for_the_old_process() -> None:
    machine = FakeOS()
    first = machine.start_process(TOOL)
    machine.end_process(first.pid)
    machine.advance(1)
    second = machine.start_process("C:\\Windows\\System32\\notepad.exe")
    assert second.pid == first.pid  # Windows-style reuse
    with pytest.raises(ProcessChangedError, match=r"notepad\.exe"):
        machine.suspend_process(first.ref)
    process = machine.process(second.pid)
    assert process is not None
    assert not process.suspended


def test_protected_processes_refuse_like_windows() -> None:
    machine = FakeOS()
    lsass = machine.process(712)
    assert lsass is not None
    with pytest.raises(NotPermittedError, match="access is denied"):
        machine.suspend_process(lsass.ref)
    with pytest.raises(NotPermittedError):
        machine.end_process(712)


def _rule(name: str = "block-1", **changes: object) -> FirewallRule:
    fields: dict[str, object] = {
        "name": name,
        "direction": Direction.OUTBOUND,
        "expires": DEFAULT_START + timedelta(minutes=15),
        "program": TOOL,
    }
    fields.update(changes)
    return FirewallRule(**fields)  # type: ignore[arg-type]


def test_firewall_rules_follow_r3() -> None:
    machine = FakeOS()
    machine.add_firewall_rule(_rule())
    assert [r.name for r in machine.firewall_rules()] == ["block-1"]
    for bad in (
        _rule("b", group="Other"),
        _rule("c", expires=DEFAULT_START),
        _rule("d", program=None),
        _rule(),
    ):
        with pytest.raises(NotPermittedError):
            machine.add_firewall_rule(bad)
    machine.remove_firewall_rule("block-1")
    machine.remove_firewall_rule("block-1")  # already gone: no-op
    assert machine.firewall_rules(FIREWALL_GROUP) == []


def test_files_and_registry_ignore_letter_case() -> None:
    machine = FakeOS()
    tool = machine.start_process(TOOL)
    machine.write_file("C:\\Users\\me\\Documents\\Report.docx", by=tool.pid, entropy=7.98)
    machine.move_file("c:/users/ME/documents/report.DOCX", "C:\\Quarantine\\report.docx")
    assert machine.file("C:\\Users\\me\\Documents\\Report.docx") is None
    moved = machine.file("c:\\quarantine\\REPORT.docx")
    assert moved is not None
    assert moved.path == "C:\\Quarantine\\report.docx"
    with pytest.raises(PathError):
        machine.move_file("C:\\nope.txt", "C:\\x.txt")
    machine.write_file("C:\\x.txt", by=tool.pid)
    with pytest.raises(PathError, match="exists"):
        machine.move_file("C:\\x.txt", "c:\\QUARANTINE\\report.docx")
    run = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    machine.set_registry(run + "\\Updater", TOOL, by=tool.pid)
    assert machine.registry_read(run.upper() + "\\updater") == TOOL
    assert machine.registry_read(run + "\\Missing") is None
    assert (
        machine.registry_export(run)
        == f'[{run}]\n"Updater"="C:\\\\Users\\\\me\\\\Downloads\\\\tool.exe"\n'
    )


def test_every_call_is_recorded_and_actions_are_separable() -> None:
    machine = FakeOS()
    tool = machine.start_process(TOOL)
    machine.processes()
    machine.suspend_process(tool.ref)
    machine.devices()
    machine.lock_screen()
    assert [c.name for c in machine.calls] == [
        "processes",
        "suspend_process",
        "devices",
        "lock_screen",
    ]
    assert machine.actions() == [Call("suspend_process", (tool.ref,)), Call("lock_screen")]
    assert machine.locked


def test_activity_queues_events_in_order() -> None:
    machine = FakeOS()
    tool = machine.start_process(TOOL, command_line="tool.exe --quiet", signer=None)
    machine.advance(0.1)
    machine.write_file("C:\\Users\\me\\a.txt", by=tool.pid, size=10)
    machine.write_file("C:\\Users\\me\\a.txt", by=tool.pid, size=20, entropy=7.9)
    machine.delete_file("C:\\Users\\me\\a.txt", by=tool.pid)
    machine.set_registry("HKCU\\Run\\x", "y", by=tool.pid)
    machine.connect("198.51.100.7", 443, by=tool.pid, domain="c2.example")
    machine.resolve("c2.example", by=tool.pid)
    keyboard = Device("USB\\VID_1234&PID_5678\\1", "keyboard", "Keyboard", "1234", "5678", "usb")
    machine.plug_device(keyboard)
    machine.unplug_device(keyboard.id)
    machine.power(PowerState.SLEEP)
    machine.end_process(tool.pid)
    events = machine.take_events()
    assert [e.event.action for e in events] == [
        "process.created",
        "file.created",
        "file.modified",
        "file.deleted",
        "registry.value_set",
        "network.connection",
        "dns.query",
        "device.connected",
        "device.removed",
        "host.sleep",
        "process.terminated",
    ]
    assert machine.take_events() == []
    assert len({e.id for e in events}) == len(events)
    created = events[0]
    assert created.process is not None
    assert created.process.parent is not None
    assert created.process.parent.name == "explorer.exe"
    assert created.process.command_line == "tool.exe --quiet"
    assert created.user.name == "me"
    assert events[1].timestamp == DEFAULT_START + timedelta(seconds=0.1)
    assert events[2].file is not None
    assert events[2].file.entropy == 7.9
    assert events[7].device is not None
    assert events[7].device.vendor_id == "1234"
    assert events[9].power is not None
    assert events[9].power.state is PowerState.SLEEP
    assert all(e.host == "pc01" and e.log_source == "endpoint" for e in events)


def test_identical_activity_gives_distinct_events() -> None:
    machine = FakeOS()
    tool = machine.start_process(TOOL)
    machine.resolve("a.example", by=tool.pid)
    machine.resolve("a.example", by=tool.pid)
    events = machine.take_events()
    assert events[1].id != events[2].id


def test_events_run_through_the_built_in_rules() -> None:
    """A FakeOS event is an ordinary Event: the existing rules read it."""
    machine = FakeOS()
    word = machine.start_process("C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE")
    machine.start_process(
        "C:\\Windows\\System32\\cmd.exe", parent=word.pid, command_line="cmd.exe /c whoami"
    )
    rules = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]
    engine = RuleEngine(rules)
    alerts = [a for e in machine.take_events() for a in engine.process(e)] + engine.finish()
    assert "PRH-PROC-002" in {a.detector_id for a in alerts}


def test_copy_into_and_remove_within_stay_inside_the_folder() -> None:
    machine = FakeOS()
    machine.write_file("C:\\copies\\a.txt", by=4312, data=b"a")
    machine.copy_into("C:\\copies\\a.txt", "C:\\Users\\me\\shop\\a.txt", "C:\\Users\\me\\shop")
    assert machine.file("C:\\Users\\me\\shop\\a.txt") is not None
    with pytest.raises(PathError, match="exists"):
        machine.copy_into("C:\\copies\\a.txt", "C:\\Users\\me\\shop\\a.txt", "C:\\Users\\me\\shop")
    with pytest.raises(PathError, match="no file"):
        machine.copy_into("C:\\copies\\b.txt", "C:\\Users\\me\\shop\\b.txt", "C:\\Users\\me\\shop")
    with pytest.raises(NotPermittedError):
        machine.copy_into("C:\\copies\\a.txt", "C:\\elsewhere\\a.txt", "C:\\Users\\me\\shop")
    machine.make_link("C:\\Users\\me\\shop\\linked")
    with pytest.raises(NotPermittedError):
        machine.copy_into(
            "C:\\copies\\a.txt", "C:\\Users\\me\\shop\\linked\\a.txt", "C:\\Users\\me\\shop"
        )
    with pytest.raises(NotPermittedError):
        machine.remove_within("C:\\Users\\me\\shop\\linked\\a.txt", "C:\\Users\\me\\shop")
    machine.remove_within("C:\\Users\\me\\shop\\a.txt", "C:\\Users\\me\\shop")
    assert machine.file("C:\\Users\\me\\shop\\a.txt") is None
    assert {c.name for c in machine.actions()} >= {"copy_into", "remove_within"}
