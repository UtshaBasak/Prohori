# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Switching off what starts by itself, and the exact way back (step 82)."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from prohori.cli import app
from prohori.cli import service as service_cli
from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.lookback.places import Autostart, Place, Places
from prohori.endpoint.os import FakeOS, PathError, RegistryData
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.response import startup
from prohori.endpoint.response.targets import RefusedError
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore
from prohori.endpoint.service.admin import AdminExit, parse
from prohori.endpoint.service.startupwatch import Look

USER = Caller(user="S-1-5-21-1-1001", elevated=False, pid=4400)
ADMIN = Caller(user="S-1-5-21-1-1001", elevated=True, pid=4401)
RUN = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Helper"
NT = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
SHELL = f"{NT}\\Winlogon\\Shell"
USERINIT = f"{NT}\\Winlogon\\Userinit"
DEBUGGER = f"{NT}\\Image File Execution Options\\sethc.exe\\Debugger"
APPINIT = f"{NT}\\Windows\\AppInit_DLLs"
SERVICE = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Helper"
TASK = "C:\\Windows\\System32\\Tasks\\Tools\\Helper"
OWN = "C:\\Windows\\System32\\usoclient.exe"


@pytest.fixture
def pc() -> FakeOS:
    made = FakeOS()
    made.system_files |= {
        OWN,
        "C:\\Windows\\System32\\SecurityHealthSystray.exe",
        "C:\\Windows\\System32\\svchost.exe",
        "C:\\Windows\\System32\\cmd.exe",
        "C:\\Windows\\System32\\good.dll",
    }
    return made


@pytest.mark.parametrize(
    ("path", "before", "off"),
    [
        (RUN, RegistryData(2, "%APPDATA%\\helper.exe"), None),
        (RUN.replace("Run\\", "RunOnce\\"), RegistryData(1, "helper.exe"), None),
        (DEBUGGER, RegistryData(1, "cmd.exe"), None),
        (SHELL, RegistryData(1, "explorer.exe, C:\\x.exe"), "explorer.exe"),
        (USERINIT, RegistryData(1, "C:\\Windows\\system32\\userinit.exe,C:\\x.exe"), "userinit"),
        (APPINIT, RegistryData(1, "C:\\x.dll"), ""),
    ],
)
def test_registry_values_go_and_come_back_with_their_type(
    pc: FakeOS, path: str, before: RegistryData, off: str | None
) -> None:
    pc.registry_put(path, before)
    found = startup.switch_off(pc, registry=path)
    assert found is not None
    found.run()
    now = pc.registry_value(path)
    if off is None:
        assert now is None
    else:
        assert now is not None
        assert off in str(now.data)
        assert "x." not in str(now.data)
    startup.undo_registry(pc, found.undo)
    assert pc.registry_value(path) == before
    assert "nothing to restore" in startup.undo_registry(pc, found.undo)
    pc.registry_put(path, RegistryData(1, "something else"))
    with pytest.raises(PathError, match="something else since"):
        startup.undo_registry(pc, found.undo)


def test_a_service_is_disabled_and_gets_its_start_type_back(pc: FakeOS) -> None:
    pc.services["helper"] = 2
    pc.registry_put(f"{SERVICE}\\ImagePath", RegistryData(2, '"C:\\Tools\\helper.exe" -s'))
    found = startup.switch_off(pc, registry=SERVICE)
    assert found is not None
    found.run()
    assert pc.service_start("Helper") == 4
    with pytest.raises(RefusedError, match="already"):
        startup.switch_off(pc, registry=SERVICE)
    startup.undo_service(pc, found.undo)
    assert pc.service_start("Helper") == 2
    assert "nothing to restore" in startup.undo_service(pc, found.undo)
    pc.services["helper"] = 3
    with pytest.raises(PathError, match="changed since"):
        startup.undo_service(pc, found.undo)
    del pc.services["helper"]
    with pytest.raises(PathError, match="any more"):
        startup.undo_service(pc, found.undo)
    with pytest.raises(RefusedError, match="no service"):
        startup.switch_off(pc, registry=SERVICE)


def test_a_task_is_switched_off_and_on(pc: FakeOS) -> None:
    pc.tasks["\\tools\\helper"] = True
    found = startup.switch_off(pc, file=TASK, command="C:\\Tools\\helper.exe")
    assert found is not None
    found.run()
    assert pc.task_enabled("\\Tools\\Helper") is False
    with pytest.raises(RefusedError, match="already"):
        startup.switch_off(pc, file=TASK)
    startup.undo_task(pc, found.undo)
    assert pc.task_enabled("\\Tools\\Helper") is True
    assert "nothing to restore" in startup.undo_task(pc, found.undo)
    pc.tasks.clear()
    with pytest.raises(PathError):
        startup.undo_task(pc, found.undo)
    with pytest.raises(RefusedError, match="no task"):
        startup.switch_off(pc, file=TASK)


@pytest.mark.parametrize(
    ("image", "library", "refused"),
    [
        (OWN, None, True),
        ("C:\\Windows\\System32\\svchost.exe -k net", "C:\\Windows\\System32\\good.dll", True),
        ("C:\\Windows\\System32\\svchost.exe -k net", "C:\\Users\\me\\evil.dll", False),
        ("C:\\Windows\\System32\\planted.exe", None, False),
        ("C:\\Windows\\System32\\cmd.exe /c C:\\x.bat", None, False),
    ],
)
def test_services_of_windows_are_refused_and_borrowed_programs_are_not(
    pc: FakeOS, image: str, library: str | None, refused: bool
) -> None:
    pc.services["helper"] = 2
    pc.registry_put(f"{SERVICE}\\ImagePath", RegistryData(2, image))
    if library is not None:
        pc.registry_put(f"{SERVICE}\\Parameters\\ServiceDll", RegistryData(2, library))
    if refused:
        with pytest.raises(RefusedError, match="belongs to Windows"):
            startup.switch_off(pc, registry=SERVICE)
    else:
        assert startup.switch_off(pc, registry=SERVICE) is not None


@pytest.mark.parametrize("name", ["Prohori", "WinDefend", "EventLog", "Sysmon64", "mpssvc"])
def test_what_protects_this_pc_stays(pc: FakeOS, name: str) -> None:
    pc.services[name.casefold()] = 2
    with pytest.raises(RefusedError, match="protects this PC"):
        startup.switch_off(pc, registry=SERVICE.replace("Helper", name))


def test_more_that_is_refused(pc: FakeOS) -> None:
    own = "%SystemRoot%\\System32\\SecurityHealthSystray.exe"
    pc.registry_put(RUN, RegistryData(2, own))
    pc.registry_put(SHELL, RegistryData(1, "explorer.exe"))
    pc.registry_put(USERINIT, RegistryData(1, "C:\\Windows\\System32\\userinit.exe,"))
    for path, why in (
        (RUN, "belongs to Windows"),
        (SHELL, "as Windows sets it"),
        (USERINIT, "as Windows sets it"),
        (DEBUGGER, "not set"),
    ):
        with pytest.raises(RefusedError, match=why):
            startup.switch_off(pc, registry=path)
    windows = "C:\\Windows\\System32\\Tasks\\Microsoft\\Windows\\UpdateOrchestrator\\Scan"
    pc.tasks["\\microsoft\\windows\\updateorchestrator\\scan"] = True
    for command, why in ((f'"{OWN}" StartScan', "belongs to Windows"), ("", "not known")):
        with pytest.raises(RefusedError, match=why):
            startup.switch_off(pc, file=windows, command=command)
    assert startup.switch_off(pc, file=windows, command='"C:\\x.exe"') is not None
    assert startup.switch_off(pc, registry="HKLM\\SOFTWARE\\Other\\Value") is None
    assert startup.switch_off(pc, file="C:\\Users\\me\\x.exe") is None


# ---------------------------------------------------------------------- the service and command

BAD = Autostart(Place.RUN_KEY, "Helper", "C:\\Users\\me\\helper.exe", RUN)
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.places = Places()
        self.log = AuditLog(
            folder / "audit", clock=self.machine.now, keys=MemoryKeyStore(b"o" * 32), fsync=False
        )
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            startup=lambda: Look(self.places),
            startup_signature=lambda _path: Signature.NONE,
        )
        self.core.start()

    def look(self) -> None:
        self.machine.advance(1800)
        assert self.core.startup_watch is not None
        self.core.startup_watch.run("every")

    def rules(self) -> list[str]:
        return [alert["rule"] for alert in self.core.recent]

    def prompt(self, _executable: Path, arguments: list[str]) -> int:
        asked = parse(arguments[1:])
        cmd = "startup_disable" if asked.action == "startup-disable" else "undo"
        answer = LoopbackClient(self.core.handle, ADMIN).send(cmd, id=asked.id)
        ok = answer.ok and all(row["ok"] for row in answer.result)
        return AdminExit.OK if ok else AdminExit.NOT_CONTAINED


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Rig]:
    made = Rig(tmp_path)
    client = LoopbackClient(made.core.handle, USER)
    monkeypatch.setattr(service_cli, "connect_service", lambda: client)
    monkeypatch.setattr(service_cli, "installed_executable", lambda: Path("prohori-service.exe"))
    monkeypatch.setattr(service_cli, "run_admin", made.prompt)
    yield made
    made.log.close()


def _run(*words: str, said: str = "") -> Result:
    return runner.invoke(app, ["startup", *words], input=said)


def _id(rig: Rig, name: str) -> str:
    listed: list[dict[str, Any]] = (
        LoopbackClient(rig.core.handle, USER).send("startup").result["startup"]
    )
    return str(next(e["id"] for e in listed if e["name"] == name))


def test_switched_off_and_put_back_from_the_command_line(rig: Rig) -> None:
    rig.look()
    rig.machine.registry_put(RUN, RegistryData(2, BAD.command))
    rig.places.autostarts.append(BAD)
    rig.look()
    assert rig.rules() == ["PRH-WIN-021"]
    wanted = _id(rig, "Helper")
    assert wanted in _run("list").output
    assert "Nothing was changed" in _run("disable", wanted, said="n\n").output
    done = _run("disable", wanted, "--yes")
    assert done.exit_code == 0, done.output
    assert rig.machine.registry_value(RUN) is None
    action = done.output.split("prohori startup restore ")[1].split()[0]
    rig.places.autostarts.clear()
    rig.look()
    listed = _run("list").output
    assert f"switched off by Prohori: {RUN}" in listed
    assert _run("restore", action).exit_code == 0
    assert rig.machine.registry_value(RUN) == RegistryData(2, BAD.command)
    # The user wanted it back, so it is no news; somebody else's second try is.
    rig.places.autostarts.append(BAD)
    rig.look()
    assert rig.rules() == ["PRH-WIN-021"]
    rig.places.autostarts.clear()
    rig.look()
    rig.places.autostarts.append(BAD)
    rig.look()
    assert rig.rules() == ["PRH-WIN-021"] * 2


def test_the_reason_of_a_refusal_is_told(rig: Rig) -> None:
    rig.places.autostarts.append(Autostart(Place.SERVICE, "WinDefend", "x", SERVICE + "x"))
    rig.places.autostarts.append(Autostart(Place.WMI, "Watcher", "cmd /c x"))
    rig.look()
    refused = _run("disable", _id(rig, "WinDefend"), "--yes")
    assert refused.exit_code == 1
    assert "there is no service" in refused.output
    assert _run("disable", _id(rig, "Watcher"), "--yes").exit_code == 1
    assert _run("disable", "st-00000000", "--yes").exit_code == 2
    assert _run("restore", "act-99").exit_code == 2


def test_a_new_administrator_is_told_and_the_old_ones_are_not(rig: Rig) -> None:
    me = Autostart(Place.ADMIN, "PC\\me", "S-1-5-21-1-1001", "S-1-5-21-1-1001")
    rig.places.admins.append(me)
    rig.look()
    rig.places.admins.append(Autostart(Place.ADMIN, "PC\\help", "S-1-5-21-1-9", "S-1-5-21-1-9"))
    rig.look()
    rig.look()
    assert rig.rules() == ["PRH-WIN-023"]


def test_a_library_in_every_program_and_a_subscription_are_odd(rig: Rig) -> None:
    rig.look()
    rig.places.autostarts += [
        Autostart(Place.INJECTED, "AppInit_DLLs", "C:\\Program Files\\x\\x.dll", APPINIT),
        Autostart(Place.WMI, "Watcher", "cmd /c x"),
    ]
    rig.look()
    assert rig.rules() == ["PRH-WIN-021"] * 2
