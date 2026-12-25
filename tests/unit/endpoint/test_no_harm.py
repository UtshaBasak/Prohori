# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What Prohori must not do to an honest PC, even when a rule is wrong.

At the level ``protect`` it once froze Sysmon. Every program that starts waits for Sysmon, so the
PC stood still. These tests are about the next program of that kind, whatever its name.
"""

import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.os import FakeOS, ProcessEntry
from prohori.endpoint.os.local import LocalOS
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.pipeline import Response
from prohori.endpoint.policy import Action, decide, never_touch_reason, parse_policy
from prohori.endpoint.policy.templates import Level, document
from prohori.endpoint.response import ResponseEngine
from prohori.endpoint.response.engine import FREEZES, STANDS_STILL, Handled, Status
from prohori.schema import Alert, Severity

WATCHER = r"C:\Program Files\Other\watcher.exe"


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.log = AuditLog(
            folder / "audit", clock=self.machine.now, keys=MemoryKeyStore(b"h" * 32), fsync=False
        )
        policy, errors = parse_policy(yaml.safe_load(document(Level.PROTECT)))
        assert policy is not None, errors
        self.policy = policy
        self.signatures: dict[str, Signature] = {}
        self.engine = ResponseEngine(
            self.machine,
            self.log,
            policy,
            signature=lambda path: self.signatures.get(path, Signature.NONE),
        )

    def alert(self, process: ProcessEntry, rule: str = "PRH-EXEC-006") -> Handled:
        now = self.machine.now()
        alert = Alert(
            detector_id=rule,
            title="wrong",
            severity=Severity.HIGH,
            event_ids=("evt-1",),
            entities={
                "process.pid": str(process.pid),
                "process.executable": process.executable or "",
            },
            first_seen=now,
            last_seen=now,
        )
        return self.engine.handle(Response(alert, decide(alert, self.policy)))

    def frozen(self) -> list[str]:
        return [p.name for p in self.machine.processes() if p.suspended]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    made.log.close()


@pytest.mark.parametrize("rule", ["PRH-EXEC-006", "PRH-RANSOM-002", "PRH-RANSOM-003"])
def test_a_freeze_that_stops_the_pc_is_taken_back_and_not_repeated(rig: Rig, rule: str) -> None:
    process = rig.machine.start_process(WATCHER)
    rig.machine.waited_for = {process.name}
    results = rig.alert(process, rule).results
    assert (results[0].status, results[0].detail) == (Status.FAILED, STANDS_STILL)
    assert rig.frozen() == []
    again = rig.alert(process, rule).results
    assert again[0].status is Status.REFUSED
    assert "stood still" in again[0].detail
    assert rig.frozen() == []


def test_an_ordinary_freeze_is_tried_out_and_stays(rig: Rig) -> None:
    process = rig.machine.start_process(WATCHER)
    assert rig.alert(process).results[0].status is Status.DONE
    assert rig.frozen() == ["watcher.exe"]
    assert any(c.name == "starts_programs" for c in rig.machine.calls)


def test_a_signed_service_is_asked_about_first(rig: Rig) -> None:
    """Another antivirus, a backup or a VPN: much may wait for it."""
    services = next(p for p in rig.machine.processes() if p.name.lower() == "services.exe")
    rig.signatures[WATCHER] = Signature.VALID
    service = rig.machine.start_process(WATCHER, parent=services.pid)
    asked = rig.alert(service).results[0]
    assert asked.status is Status.PROPOSED
    assert rig.frozen() == []
    assert rig.engine.approve(asked.id).status is Status.DONE  # the user may still say yes
    unsigned = rig.machine.start_process(r"C:\Users\me\x.exe", parent=services.pid)
    assert rig.alert(unsigned).results[0].status is Status.DONE
    by_hand = rig.machine.start_process(WATCHER)  # the same program, but not as a service
    assert rig.alert(by_hand).results[0].status is Status.DONE


@pytest.mark.parametrize(
    "path",
    [
        r"C:\Windows\System32\sysmon.exe",
        r"C:\Windows\System32\dllhost.exe",
        r"C:\Windows\System32\RuntimeBroker.exe",
        r"C:\Windows\System32\vmcompute.exe",
        r"C:\Windows\System32\DriverStore\FileRepository\x\helper.exe",
        r"C:\Windows\SysWOW64\anything-not-known-here.exe",
        r"\\?\C:\Windows\servicing\TrustedInstaller.exe",
    ],
)
def test_nothing_of_windows_own_is_touched(path: str) -> None:
    assert never_touch_reason({"process.executable": path, "process.pid": "77"}) is not None


@pytest.mark.parametrize(
    "path",
    [
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r"C:\Windows\SysWOW64\cmd.exe",
        r"C:\Windows\System32\mshta.exe",
        r"C:\Windows\System32\vssadmin.exe",
        r"C:\Windows\Temp\sysmon.exe",
        r"C:\Windows\System32\Tasks\dllhost.exe",
        r"C:\Windows\System32\spool\drivers\color\dllhost.exe",
        r"D:\Windows.old\sysmon.exe",
        r"C:\Users\me\Windows\sysmon.exe",
    ],
)
def test_what_attackers_use_can_still_be_held(path: str) -> None:
    assert never_touch_reason({"process.executable": path, "process.pid": "77"}) is None


def test_every_action_that_freezes_is_tried_out() -> None:
    assert {a for a in Action if a.value.startswith("suspend")} == FREEZES


class Real(LocalOS):
    """Only the start of a program that does nothing; no other part is reached."""

    def __init__(self, *program: str) -> None:
        self.nothing_program = program

    def priority_from(self, value: int) -> Any:
        raise NotImplementedError

    def priority_value(self, priority: Any) -> int:
        raise NotImplementedError

    def join_command(self, arguments: list[str]) -> str:
        raise NotImplementedError


def test_whether_the_pc_starts_programs_is_really_asked() -> None:
    assert Real(sys.executable, "-c", "").starts_programs(30)
    assert Real("/not/there").starts_programs(5)  # that says nothing about the PC
    began = time.monotonic()
    assert not Real(sys.executable, "-c", "import time; time.sleep(20)").starts_programs(1)
    assert time.monotonic() - began < 10
