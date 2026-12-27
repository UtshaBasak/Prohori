# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Windows backend, with every part that would reach the real machine replaced: the
commands it builds, how it reads their output, and how it maps errors. Nothing here runs
PowerShell, icacls or psutil against this PC (R8); ``tests_live/`` does that on CI runners."""

import base64
import contextlib
import json
import os
import subprocess
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.os import (
    Direction,
    FirewallRule,
    NotPermittedError,
    OSActionError,
    PathError,
    Priority,
    ProcessChangedError,
    ProcessNotFoundError,
    ProcessRef,
    RegistryData,
    local,
)
from prohori.endpoint.os import windows as w

HOSTILE = "C:\\x'; Remove-Item C:\\ -Recurse; '\\evil.exe"
LATER = datetime.now(UTC) + timedelta(hours=1)


@dataclass
class FakeRunner:
    outputs: list[local.Completed] = field(default_factory=list)
    calls: list[tuple[list[str], dict[str, str]]] = field(default_factory=list)

    def __call__(self, args: list[str], *, env: Mapping[str, str] | None = None) -> local.Completed:
        self.calls.append((args, dict(env or {})))
        return self.outputs.pop(0) if self.outputs else local.Completed(0, '"ok"', "")

    def script(self, index: int = -1) -> str:
        return base64.b64decode(self.calls[index][0][-1]).decode("utf-16-le")

    def data(self, index: int = -1) -> Any:
        return json.loads(self.calls[index][1][w.DATA_VARIABLE])


@dataclass
class FakeRegistry:
    store: dict[str, Any] = field(default_factory=dict)
    kinds: dict[str, int] = field(default_factory=dict)

    def read(self, path: str) -> str | None:
        return self.store.get(path)

    def typed(self, path: str) -> tuple[int, object] | None:
        found = self.store.get(path)
        return None if found is None else (self.kinds.get(path, 1), found)

    def write(self, path: str, data: Any, kind: int = 1) -> None:
        self.store[path] = data
        self.kinds[path] = kind

    def delete(self, path: str) -> None:
        self.store.pop(path, None)

    def values(self, key: str) -> list[tuple[str, str]]:
        return sorted(
            (p.rsplit("\\", 1)[1], d) for p, d in self.store.items() if p.startswith(key + "\\")
        )


class _Error(Exception):
    pass


class FakePs:
    """Just enough of psutil."""

    NoSuchProcess = type("NoSuchProcess", (_Error,), {})
    AccessDenied = type("AccessDenied", (_Error,), {})
    ZombieProcess = type("ZombieProcess", (_Error,), {})
    STATUS_STOPPED = "stopped"
    IDLE_PRIORITY_CLASS = 0x40
    NORMAL_PRIORITY_CLASS = 0x20
    BELOW_NORMAL_PRIORITY_CLASS = 0x4000
    ABOVE_NORMAL_PRIORITY_CLASS = 0x8000
    HIGH_PRIORITY_CLASS = 0x80

    def __init__(self) -> None:
        self.table: dict[int, FakeProc] = {}

    def Process(self, pid: int) -> "FakeProc":  # noqa: N802 - psutil's name
        if pid not in self.table:
            raise self.NoSuchProcess(pid)
        return self.table[pid]

    def process_iter(self) -> Iterator["FakeProc"]:
        return iter(list(self.table.values()))


@dataclass
class FakeProc:
    ps: FakePs
    pid: int
    started: float
    exe_path: str = "C:\\Tools\\helper.exe"
    state: str = "running"
    priority: int = 0x20
    denied: bool = False
    log: list[str] = field(default_factory=list)

    @contextlib.contextmanager
    def oneshot(self) -> Iterator[None]:
        yield

    def is_running(self) -> bool:
        return self.ps.table.get(self.pid) is self

    def create_time(self) -> float:
        return self.started

    def name(self) -> str:
        return self.exe_path.rsplit("\\", 1)[-1]

    def exe(self) -> str:
        if self.denied:
            raise self.ps.AccessDenied(self.pid)
        return self.exe_path

    def cmdline(self) -> list[str]:
        return [self.exe_path, "--flag", "a b"]

    def username(self) -> str:
        return "PC\\me"

    def nice(self, value: int | None = None) -> int:
        if value is not None:
            self._guard()
            self.priority = value
        return self.priority

    def ppid(self) -> int:
        return 4312

    def status(self) -> str:
        return self.state

    def _guard(self) -> None:
        if self.denied:
            raise self.ps.AccessDenied(self.pid)

    def suspend(self) -> None:
        self._guard()
        self.state = "stopped"
        self.log.append("suspend")

    def resume(self) -> None:
        self._guard()
        self.state = "running"
        self.log.append("resume")

    def kill(self) -> None:
        self._guard()
        del self.ps.table[self.pid]

    def cwd(self) -> str:
        self._guard()
        return "C:\\Users\\me\\shop"


def _machine(**parts: Any) -> w.WindowsOS:
    defaults: dict[str, Any] = {
        "runner": FakeRunner(),
        "processes": FakePs(),
        "registry": FakeRegistry(),
        "lock": lambda: None,
        "environ": {"SystemRoot": "C:\\Windows", "ProgramData": "C:\\ProgramData"},
    }
    return w.WindowsOS(**(defaults | parts))


def test_the_real_backend_is_blocked_in_tests() -> None:
    with pytest.raises(w.RealMachineBlockedError, match="runner"):
        w.WindowsOS(processes=FakePs(), registry=FakeRegistry(), lock=lambda: None)
    with pytest.raises(w.RealMachineBlockedError):
        w.WindowsOS()
    _machine()  # every part replaced: allowed


# ---------------------------------------------------------------------- PowerShell


def test_values_go_to_powershell_as_data_never_as_script() -> None:
    runner = FakeRunner()
    machine = _machine(runner=runner)
    rule = FirewallRule("Prohori act-1 outbound", Direction.OUTBOUND, LATER, program=HOSTILE)
    machine.add_firewall_rule(rule)
    args, env = runner.calls[0]
    assert args[:6] == [
        w.POWERSHELL,
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
    ]
    assert runner.script() == w.ADD_RULE
    assert HOSTILE not in " ".join(args)
    assert HOSTILE not in runner.script()
    data = runner.data()
    assert data == {
        "name": "Prohori act-1 outbound",
        "group": "Prohori",
        "direction": "Outbound",
        "description": "prohori-expires=" + LATER.isoformat(),
        "program": HOSTILE,
        "remote": None,
    }
    assert env["SystemRoot"] == "C:\\Windows"  # the environment is passed on


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        (FirewallRule("x", Direction.INBOUND, LATER, program="a", group="Other"), "group"),
        (
            FirewallRule("x", Direction.INBOUND, datetime(2020, 1, 1, tzinfo=UTC), program="a"),
            "future",
        ),
        (FirewallRule("x", Direction.INBOUND, LATER), "program or a remote"),
    ],
)
def test_rules_prohori_must_not_add_are_refused_before_powershell(
    rule: FirewallRule, message: str
) -> None:
    runner = FakeRunner()
    with pytest.raises(NotPermittedError, match=message):
        _machine(runner=runner).add_firewall_rule(rule)
    assert runner.calls == []


def test_listing_rules_reads_windows_output() -> None:
    listing = [
        {
            "name": "Prohori act-3 outbound",
            "group": "Prohori",
            "direction": "Outbound",
            "description": "prohori-expires=2026-12-05T08:00:00+00:00",
            "program": "C:\\Tools\\helper.exe",
            "remote": "Any",
        },
        {
            "name": "Prohori act-4 inbound",
            "group": "Prohori",
            "direction": "Inbound",
            "description": "made by hand",
            "program": "Any",
            "remote": "203.0.113.9",
        },
    ]
    runner = FakeRunner([local.Completed(0, json.dumps(listing), "")])
    rules = _machine(runner=runner).firewall_rules()
    assert runner.data() == {"group": "Prohori"}
    assert rules[0].program == "C:\\Tools\\helper.exe"
    assert rules[0].remote_address is None
    assert rules[0].expires == datetime(2026, 12, 5, 8, tzinfo=UTC)
    assert rules[1].direction is Direction.INBOUND
    assert rules[1].program is None
    assert rules[1].expires == w.UNKNOWN_EXPIRY  # unreadable expiry: long expired


def test_one_rule_comes_back_as_an_object_and_none_as_nothing() -> None:
    one = {"name": "n", "group": "Prohori", "direction": "Inbound", "remote": "203.0.113.1"}
    runner = FakeRunner([local.Completed(0, json.dumps(one), ""), local.Completed(0, "", "")])
    machine = _machine(runner=runner)
    assert [r.name for r in machine.firewall_rules()] == ["n"]
    assert machine.firewall_rules() == []


def test_removing_names_the_group() -> None:
    runner = FakeRunner()
    _machine(runner=runner).remove_firewall_rule("Prohori act-1 inbound")
    assert runner.data() == {"name": "Prohori act-1 inbound", "group": "Prohori"}
    assert runner.script() == w.REMOVE_RULE


@pytest.mark.parametrize(
    ("stderr", "error"),
    [
        ("New-NetFirewallRule : Access is denied.", NotPermittedError),
        ("not a Prohori rule", NotPermittedError),
        ("Something else broke", OSActionError),
    ],
)
def test_powershell_errors_are_mapped(stderr: str, error: type[Exception]) -> None:
    runner = FakeRunner([local.Completed(1, "", stderr)])
    with pytest.raises(error):
        _machine(runner=runner).remove_firewall_rule("x")


def test_devices_are_read_with_their_ids() -> None:
    items = [
        {"id": "USB\\VID_046D&PID_C52B\\5&1", "type": "HIDClass", "name": "Receiver"},
        {"id": "ROOT\\NET\\0000", "type": "Net", "name": None},
    ]
    runner = FakeRunner([local.Completed(0, json.dumps(items), "")])
    devices = _machine(runner=runner).devices()
    assert (devices[1].vendor_id, devices[1].product_id, devices[1].bus) == ("046d", "c52b", "usb")
    assert devices[0].vendor_id is None


# ---------------------------------------------------------------------- files


def test_files(tmp_path: Path) -> None:
    runner = FakeRunner()
    machine = _machine(runner=runner)
    source = tmp_path / "a.txt"
    source.write_bytes(b"content")
    digest = machine.file_sha256(str(source))
    copy = tmp_path / "copies" / "a.txt"
    machine.copy_file(str(source), str(copy))
    assert copy.read_bytes() == b"content"
    with pytest.raises(PathError, match="exists"):
        machine.copy_file(str(source), str(copy))
    moved = tmp_path / "q" / "1" / "a.txt.quarantine"
    machine.move_file(str(source), str(moved))
    assert not machine.file_exists(str(source))
    assert machine.file_sha256(str(moved)) == digest
    with pytest.raises(PathError):
        machine.move_file(str(source), str(moved))
    with pytest.raises(PathError):
        machine.file_sha256(str(source))
    note = tmp_path / "q" / "1" / "record.json"
    machine.write_text(str(note), "{}\n")
    machine.write_text(str(note), '{"x": 1}\n')
    assert note.read_text(encoding="utf-8") == '{"x": 1}\n'
    machine.set_execute_denied(str(moved), denied=True)
    machine.set_execute_denied(str(moved), denied=False)
    assert runner.calls[0][0] == [w.ICACLS, str(moved), "/deny", "*S-1-1-0:(X)"]
    assert runner.calls[1][0] == [w.ICACLS, str(moved), "/remove:d", "*S-1-1-0"]
    with pytest.raises(PathError):
        machine.set_execute_denied(str(source), denied=True)


def test_icacls_failure_is_reported(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_bytes(b"x")
    runner = FakeRunner([local.Completed(5, "Access is denied.", "")])
    with pytest.raises(NotPermittedError):
        _machine(runner=runner).set_execute_denied(str(target), denied=True)


def test_expand_path() -> None:
    machine = _machine()
    assert machine.expand_path("%SystemRoot%") == "C:\\Windows"
    assert machine.expand_path("%systemroot%\\System32") == "C:\\Windows\\System32"
    assert machine.expand_path("%Unknown%\\x") == "%Unknown%\\x"


# ---------------------------------------------------------------------- registry


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("HKCU\\Software\\X", ("HKEY_CURRENT_USER", "Software\\X")),
        ("hkey_local_machine\\Software", ("HKEY_LOCAL_MACHINE", "Software")),
        ("\\REGISTRY\\MACHINE\\Software\\X", ("HKEY_LOCAL_MACHINE", "Software\\X")),
        ("HKU\\S-1-5-21-1\\Software", ("HKEY_USERS", "S-1-5-21-1\\Software")),
    ],
)
def test_registry_paths(path: str, expected: tuple[str, str]) -> None:
    assert w.split_registry_path(path) == expected


def test_registry_paths_that_cannot_be_used() -> None:
    with pytest.raises(PathError):
        w.split_registry_path("HKCR\\x")
    with pytest.raises(PathError):
        w.split_value_path("HKCU")


def test_registry_through_the_backend() -> None:
    registry = FakeRegistry()
    machine = _machine(registry=registry)
    run = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    machine.registry_put(run + "\\Updater", RegistryData(2, '"C:\\x.exe"'))
    assert machine.registry_value(run + "\\Updater") == RegistryData(2, '"C:\\x.exe"')
    assert machine.registry_read(run + "\\Updater") == '"C:\\x.exe"'
    assert machine.registry_export(run) == f'[{run}]\n"Updater"="\\"C:\\\\x.exe\\""\n'
    machine.registry_delete(run + "\\Updater")
    assert machine.registry_read(run + "\\Updater") is None


def test_odd_registry_values() -> None:
    registry = FakeRegistry({"HKLM\\a\\n": 5, "HKLM\\a\\l": ["x", "y"], "HKLM\\a\\b": b"\0"})
    machine = _machine(registry=registry)
    assert machine.registry_value("HKLM\\a\\n") == RegistryData(1, 5)
    assert machine.registry_value("HKLM\\a\\l") == RegistryData(1, ["x", "y"])
    assert machine.registry_value("HKLM\\a\\none") is None
    with pytest.raises(PathError, match="binary"):
        machine.registry_value("HKLM\\a\\b")


# ---------------------------------------------------------------------- services, tasks, owners


def test_services_and_tasks() -> None:
    services: list[tuple[str, int]] = []
    start = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Helper\\Start"
    runner = FakeRunner()
    machine = _machine(
        registry=FakeRegistry({start: 2}),
        runner=runner,
        set_service_start=lambda name, how: services.append((name, how)),
    )
    assert machine.service_start("Helper") == 2
    assert machine.service_start("Other") is None
    machine.set_service_start("Helper", 4)
    assert services == [("Helper", 4)]
    machine.set_task_enabled("\\Tools\\Helper", enabled=False)
    assert runner.calls[-1][0] == [w.SCHTASKS, "/change", "/tn", "\\Tools\\Helper", "/disable"]


@pytest.mark.parametrize(
    ("answer", "code", "expected"),
    [
        ("<Task><Settings><Enabled>false</Enabled></Settings></Task>", 0, False),
        ("<Task><Settings><Hidden>false</Hidden></Settings></Task>", 0, True),
        ("<Task><Triggers><Enabled>false</Enabled></Triggers><Settings/></Task>", 0, True),
        ("", 1, None),
    ],
)
def test_whether_a_task_is_on(answer: str, code: int, expected: bool | None) -> None:
    def run(args: Any, **_kwargs: Any) -> "subprocess.CompletedProcess[str]":
        return subprocess.CompletedProcess(args, code, answer, "")

    assert _machine(runner=run).task_enabled("\\Helper") is expected


@pytest.mark.parametrize(
    ("path", "owner", "expected"),
    [
        ("C:\\Windows\\System32\\a.exe", w.TRUSTED_INSTALLER, True),
        ("C:\\Windows\\System32\\a.exe", "S-1-5-18", False),
        ("C:\\Tools\\a.exe", w.TRUSTED_INSTALLER, False),
        ("C:\\Windows\\none.exe", FileNotFoundError(), False),
        ("C:\\Windows\\locked.exe", PermissionError(), True),
    ],
)
def test_what_belongs_to_windows(path: str, owner: Any, expected: bool) -> None:
    def ask(_path: str) -> str:
        if isinstance(owner, Exception):
            raise owner
        return str(owner)

    assert _machine(owner=ask).belongs_to_system(path) is expected


# ---------------------------------------------------------------------- processes


def _with_process(**fields: Any) -> tuple[w.WindowsOS, FakeProc, ProcessRef]:
    ps = FakePs()
    proc = FakeProc(ps, 6120, 1_780_000_000.25, **fields)
    ps.table[proc.pid] = proc
    machine = _machine(processes=ps)
    return machine, proc, ProcessRef(6120, datetime.fromtimestamp(proc.started, UTC))


def test_a_process_is_listed_with_its_start_time() -> None:
    machine, _proc, ref = _with_process()
    entry = machine.process(6120)
    assert entry is not None
    assert entry.ref == ref
    assert entry.executable == "C:\\Tools\\helper.exe"
    assert entry.command_line == 'C:\\Tools\\helper.exe --flag "a b"'
    assert entry.priority is Priority.NORMAL
    assert machine.process(1) is None
    assert [e.pid for e in machine.processes()] == [6120]


def test_suspend_resume_kill_and_priority() -> None:
    machine, proc, ref = _with_process()
    machine.suspend_process(ref)
    entry = machine.process(6120)
    assert entry is not None
    assert entry.suspended
    machine.resume_process(ref)
    machine.set_priority(ref, Priority.IDLE)
    assert proc.priority == 0x40
    assert proc.log == ["suspend", "resume"]
    machine.kill_process(ref)
    assert machine.process(6120) is None
    with pytest.raises(ProcessNotFoundError):
        machine.resume_process(ref)


def test_a_reused_pid_is_refused() -> None:
    machine, proc, ref = _with_process()
    proc.started += 0.001
    with pytest.raises(ProcessChangedError):
        machine.suspend_process(ref)
    assert proc.log == []


def test_access_denied_is_not_permitted() -> None:
    machine, _proc, ref = _with_process(denied=True)
    with pytest.raises(NotPermittedError):
        machine.suspend_process(ref)
    entry = machine.process(6120)
    assert entry is not None
    assert entry.executable is None  # a protected process still lists, without its path


def test_lock_screen_uses_the_given_function() -> None:
    locked: list[bool] = []
    _machine(lock=lambda: locked.append(True)).lock_screen()
    assert locked == [True]


def test_parse_helpers() -> None:
    assert w.parse_expiry(None) == w.UNKNOWN_EXPIRY
    assert w.parse_expiry("prohori-expires=nonsense") == w.UNKNOWN_EXPIRY
    assert w.powershell_args("x")[-1] == base64.b64encode("x".encode("utf-16-le")).decode()


# ---------------------------------------------------------------------- locking the screen


def test_on_the_user_desktop_the_screen_is_locked_directly() -> None:
    assert w.plan_lock(2, 2, "C:/Windows/System32") == w.LockPlan()


def test_from_the_service_the_lock_runs_in_the_console_session() -> None:
    plan = w.plan_lock(0, 3, "C:/Windows/System32/")
    assert plan.session == 3
    assert plan.command is not None
    assert plan.command.endswith('rundll32.exe" user32.dll,LockWorkStation')
    assert plan.command.startswith('"C:/Windows/System32')


@pytest.mark.parametrize("console", [w.NO_CONSOLE_SESSION, 0])
def test_without_anyone_at_the_screen_locking_is_refused(console: int) -> None:
    with pytest.raises(OSActionError, match="no one is signed in"):
        w.plan_lock(0, console, "C:/Windows/System32")


# ---------------------------------------------------------------------- agents' folders


def test_a_number_that_was_given_out_again_names_the_new_program() -> None:
    """psutil still lists the one that ended; an agent's tree was frozen without its new cmd.exe."""
    ps = FakePs()
    old = FakeProc(ps, 6492, 1000.0, "C:\\Tools\\long-gone.exe")
    gone = FakeProc(ps, 77, 1000.0)
    ps.table[6492] = FakeProc(ps, 6492, 2000.0, "C:\\Windows\\System32\\cmd.exe")
    ps.process_iter = lambda: iter([gone, old])  # type: ignore[method-assign]
    (entry,) = _machine(processes=ps).processes()
    assert (entry.pid, entry.name) == (6492, "cmd.exe")
    assert entry.ref.started.timestamp() == 2000.0


def test_a_process_folder_is_read_only_for_the_same_process() -> None:
    ps = FakePs()
    ps.table[1000] = FakeProc(ps, 1000, 1_000_000.0)
    machine = _machine(processes=ps)
    ref = ProcessRef(1000, datetime.fromtimestamp(1_000_000.0, UTC))
    assert machine.process_folder(ref) == "C:\\Users\\me\\shop"
    assert machine.process_folder(ProcessRef(1000, ref.started + timedelta(seconds=5))) is None
    ps.table[1000].denied = True
    assert machine.process_folder(ref) is None
    assert machine.process_folder(ProcessRef(2000, ref.started)) is None


def _tree(tmp_path: Path) -> Path:
    shop = tmp_path / "shop"
    (shop / "src").mkdir(parents=True)
    (shop / "src" / "a.py").write_text("a", encoding="utf-8")
    (shop / "README.md").write_text("readme", encoding="utf-8")
    (shop / "node_modules" / "x").mkdir(parents=True)
    (shop / "node_modules" / "x" / "index.js").write_text("x", encoding="utf-8")
    return shop


def test_listing_leaves_out_rebuildable_folders_and_hard_links(tmp_path: Path) -> None:
    shop = _tree(tmp_path)
    os.link(shop / "README.md", shop / "src" / "second-name.md")
    listed = _machine().list_files(str(shop), 10)
    assert listed == sorted([(str(shop / "src" / "a.py"), 1)])
    assert _machine().list_files(str(shop), 0) is None


def test_listing_does_not_enter_a_link(tmp_path: Path) -> None:
    shop = _tree(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("s", encoding="utf-8")
    _link_folder(shop / "linked", outside)
    listed = _machine().list_files(str(shop), 10)
    assert [Path(p).name for p, _ in listed or []] == ["README.md", "a.py"]
    machine = _machine()
    assert machine.crosses_link(str(shop), str(shop / "linked" / "secret.txt"))
    assert not machine.crosses_link(str(shop), str(shop / "src" / "gone" / "a.py"))
    assert machine.crosses_link(str(shop), str(tmp_path / "elsewhere.txt"))


def _link_folder(link: Path, target: Path) -> None:
    """A junction on Windows (no privilege needed), a symbolic link elsewhere."""
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_a_file_is_copied_into_a_folder_made_on_the_way(tmp_path: Path) -> None:
    shop = _tree(tmp_path)
    source = tmp_path / "copy.bin"
    source.write_bytes(b"\x00data" * 1000)
    target = shop / "gone" / "deeper" / "a.bin"
    _machine().copy_into(str(source), str(target), str(shop))
    assert target.read_bytes() == source.read_bytes()
    with pytest.raises(PathError, match="exists"):
        _machine().copy_into(str(source), str(target), str(shop))
    with pytest.raises(NotPermittedError, match="not inside"):
        _machine().copy_into(str(source), str(tmp_path / "outside.bin"), str(shop))


def test_nothing_is_copied_through_a_junction(tmp_path: Path) -> None:
    shop = _tree(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    _link_folder(shop / "linked", outside)
    source = tmp_path / "copy.bin"
    source.write_bytes(b"data")
    with pytest.raises(NotPermittedError, match="link"):
        _machine().copy_into(str(source), str(shop / "linked" / "a.bin"), str(shop))
    assert list(outside.iterdir()) == []


def test_a_junction_missed_by_the_folder_check_is_caught_by_the_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The race: the folder was plain when checked and a junction when the file was opened."""
    shop = _tree(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    _link_folder(shop / "linked", outside)
    monkeypatch.setattr(local, "_plain_folder", lambda _folder: None)
    source = tmp_path / "copy.bin"
    source.write_bytes(b"data")
    with pytest.raises(NotPermittedError, match="outside"):
        _machine().copy_into(str(source), str(shop / "linked" / "a.bin"), str(shop))
    assert list(outside.iterdir()) == []  # the empty file it opened there is gone


def test_a_file_put_back_is_removed_only_inside_its_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shop = _tree(tmp_path)
    machine = _machine()
    machine.remove_within(str(shop / "README.md"), str(shop))
    assert not (shop / "README.md").exists()
    machine.remove_within(str(shop / "README.md"), str(shop))  # gone: nothing happens
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("k", encoding="utf-8")
    _link_folder(shop / "linked", outside)
    with pytest.raises(NotPermittedError, match="outside"):
        machine.remove_within(str(shop / "linked" / "keep.txt"), str(shop))
    assert (outside / "keep.txt").exists()
    with pytest.raises(NotPermittedError, match="not inside"):
        machine.remove_within(str(outside / "keep.txt"), str(shop))


#: Stand-ins for the firewall commands: rule "b" cannot be read, and is gone when ``GONE`` is set.
FIREWALL_STANDINS = """
function Get-NetFirewallRule {
  param($Group, $Name, $ErrorAction)
  if ($Name) { if (-not $env:GONE) { [pscustomobject]@{ Name = $Name } }; return }
  foreach ($n in 'a', 'b', 'c') {
    [pscustomobject]@{ Name = $n; Group = $Group; Direction = 'Outbound'; Description = 'd' }
  }
}
function Get-NetFirewallApplicationFilter {
  param([Parameter(ValueFromPipeline)]$Rule)
  process {
    if ($Rule.Name -eq 'b') { throw 'The requested object could not be found.' }
    [pscustomobject]@{ Program = 'x.exe' }
  }
}
function Get-NetFirewallAddressFilter {
  param([Parameter(ValueFromPipeline)]$Rule)
  process { [pscustomobject]@{ RemoteAddress = @('192.0.2.1', '192.0.2.2') } }
}
"""


@pytest.mark.skipif(sys.platform != "win32", reason="runs Windows PowerShell")
@pytest.mark.parametrize("gone", [True, False])
def test_a_rule_removed_while_the_list_is_read(gone: bool) -> None:
    """The real script against the stand-ins, so this PC's firewall is not read."""
    env = {**os.environ, w.DATA_VARIABLE: json.dumps({"group": "Prohori"})}
    env.pop("GONE", None)
    if gone:
        env["GONE"] = "1"
    done = subprocess.run(  # noqa: S603 - a fixed script
        w.powershell_args(FIREWALL_STANDINS + w.LIST_RULES),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if not gone:
        assert done.returncode != 0
        assert "could not be found" in done.stderr
        return
    assert done.returncode == 0, done.stderr
    rules = json.loads(done.stdout)
    assert [r["name"] for r in rules] == ["a", "c"]
    assert rules[0]["remote"] == "192.0.2.1,192.0.2.2"


@pytest.mark.parametrize("fact", ["exe", "cmdline", "username", "nice", "status"])
def test_one_refused_fact_does_not_hide_a_process(
    fact: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One that is missing from the list would not be frozen with its tree."""
    ps = FakePs()
    ps.table[42] = FakeProc(ps, 42, 1_700_000_000.0)

    def refuse(_self: FakeProc, _value: object = None) -> None:
        raise OSError(299, "only a part was read")

    monkeypatch.setattr(FakeProc, fact, refuse)
    assert [p.pid for p in _machine(processes=ps).processes()] == [42]


def test_a_running_program_is_known_by_its_full_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """Alerts write the names out, so a program started as RUNNER~1 passed for another one."""
    monkeypatch.setattr(w, "long_path", lambda path: path.replace("ME~1", "me and you"))
    ps = FakePs()
    ps.table[7] = FakeProc(ps, 7, 1_000_000.0, exe_path="C:\\Users\\ME~1\\x.exe")
    entry = _machine(processes=ps).process(7)
    assert entry is not None
    assert entry.executable == "C:\\Users\\me and you\\x.exe"
