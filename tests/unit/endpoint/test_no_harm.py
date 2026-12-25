# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What Prohori must not do to an honest PC, even when a rule is wrong.

At the level ``protect`` it once froze Sysmon. Every program that starts waits for Sysmon, so the
PC stood still. These tests are about the next program of that kind, whatever its name.
"""

import sys
import time
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, verify
from prohori.endpoint.os import FakeOS, ProcessEntry
from prohori.endpoint.os.local import LocalOS
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.pipeline import Response
from prohori.endpoint.policy import Action, decide, never_touch_reason, parse_policy
from prohori.endpoint.policy.templates import Level, document
from prohori.endpoint.response import ResponseEngine
from prohori.endpoint.response.engine import FREEZES, STANDS_STILL, Handled, Status
from prohori.endpoint.response.journal import ActionRecord, State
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

    def alert(
        self,
        process: ProcessEntry,
        rule: str = "PRH-EXEC-006",
        severity: Severity = Severity.HIGH,
    ) -> Handled:
        now = self.machine.now()
        alert = Alert(
            detector_id=rule,
            title="wrong",
            severity=severity,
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


@pytest.mark.parametrize("rule", ["PRH-EXEC-006", "PRH-RANSOM-002", "PRH-RANSOM-005"])
def test_a_freeze_that_stops_the_pc_is_taken_back_and_not_repeated(rig: Rig, rule: str) -> None:
    process = rig.machine.start_process(WATCHER)
    rig.machine.waited_for = {process.name}
    results = rig.alert(process, rule).results
    assert (results[0].status, results[0].detail) == (Status.FAILED, STANDS_STILL)
    assert rig.frozen() == []
    again = rig.alert(process, rule).results
    assert again[0].status is Status.PROPOSED  # the user is asked from then on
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
    by_hand = rig.machine.start_process(WATCHER)  # signed, but not a service
    assert rig.alert(by_hand).results[0].status is Status.PROPOSED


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


# ---------------------------------------------------------------- the way back


def _cut_off(rig: Rig) -> str:
    now = rig.machine.now()
    alert = Alert(
        detector_id="PRH-LAN-001",
        title="x",
        severity=Severity.HIGH,
        event_ids=("evt-1",),
        entities={},
        first_seen=now,
        last_seen=now,
    )
    done = rig.engine.act_now(alert, Action.ISOLATE_HOST, timedelta(hours=1))
    assert done.status is Status.DONE
    return done.id


def test_the_way_back_works_when_nothing_can_be_written(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    process = rig.machine.start_process(r"C:\Users\me\x.exe")
    rig.alert(process)
    _cut_off(rig)

    def full(*_: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(rig.log, "append", full)
    assert all(r.ok for r in rig.engine.release_all())
    assert rig.frozen() == []
    assert rig.machine.firewall_rules() == []


def test_a_block_ends_although_the_journal_is_lost(rig: Rig, tmp_path: Path) -> None:
    _cut_off(rig)
    with AuditLog(
        tmp_path / "another", clock=rig.machine.now, keys=MemoryKeyStore(b"n" * 32), fsync=False
    ) as log:
        later = ResponseEngine(rig.machine, log, rig.policy)  # it knows nothing of the block
        assert later.sweep() == 0  # its time is not over
        rig.machine.advance(3700)
        assert later.sweep() == 2
        assert rig.machine.firewall_rules() == []
        _cut_off(rig)
        assert all(r.ok for r in later.release_containment())  # as `service uninstall` does
        assert rig.machine.firewall_rules() == []


def test_one_undo_that_fails_does_not_keep_the_others(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cut_off(rig)
    rig.alert(rig.machine.start_process(r"C:\Users\me\x.exe"))

    def slow(_name: str) -> None:
        raise RuntimeError("PowerShell did not answer")

    monkeypatch.setattr(rig.machine, "remove_firewall_rule", slow)
    results = rig.engine.release_all()
    assert not all(r.ok for r in results)  # and `service uninstall` stops there
    assert rig.frozen() == []


def test_release_keeps_the_files_that_were_put_back(rig: Rig) -> None:
    record = ActionRecord(
        "act-9", Action.RESTORE_AGENT_FILES.value, "a", "PRH-WIN-013", "files", "", None,
        {"kind": "remove_restored", "files": []}, State.ACTIVE,
    )  # fmt: skip
    rig.engine.actions["act-9"] = record
    assert rig.engine.release_all() == []
    assert record.state is State.ACTIVE


def test_what_the_user_let_go_is_not_held_again_by_itself(rig: Rig) -> None:
    process = rig.machine.start_process(r"C:\Users\me\x.exe")
    first = rig.alert(process).results[0]
    assert rig.engine.undo(first.id).ok
    assert rig.alert(process).results[0].status is Status.PROPOSED
    assert rig.frozen() == []
    other = rig.machine.start_process(r"C:\Users\me\y.exe")
    assert rig.alert(other).results[0].status is Status.DONE


def test_the_log_opens_although_its_last_line_is_damaged(tmp_path: Path) -> None:
    clock, keys = FakeOS().now, MemoryKeyStore(b"d" * 32)
    with AuditLog(tmp_path, clock=clock, keys=keys, fsync=False) as log:
        log.append("note", {"n": 1})
    with (tmp_path / "audit.jsonl").open("ab") as file:
        file.write(b"\x00\x00\x00\n{broken\n")
    with AuditLog(tmp_path, clock=clock, keys=keys, fsync=False) as log:
        log.append("note", {"n": 2})
    assert verify(tmp_path, key=keys.get()).ok
    (kept,) = tmp_path.glob("damaged-*.txt")
    assert kept.read_bytes() == b"\x00\x00\x00\n{broken\n"


@pytest.mark.parametrize(
    "path",
    [
        "/sbin/launchd",
        "/System/Library/CoreServices/WindowServer",
        "/usr/libexec/opendirectoryd",
        "/usr/bin/ibus-daemon",
    ],
)
def test_nothing_of_macos_own_is_touched(path: str) -> None:
    assert never_touch_reason({"process.executable": path}) is not None
    assert never_touch_reason({"process.executable": "/Users/me/launchd"}) is None


def test_a_failed_trial_makes_no_interpreter_untouchable(rig: Rig) -> None:
    shell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    first = rig.machine.start_process(shell)
    rig.machine.waited_for = {first.name}  # the PC was busy
    assert rig.alert(first).results[0].status is Status.FAILED
    rig.machine.waited_for = set()
    assert rig.alert(rig.machine.start_process(shell)).results[0].status is Status.DONE


def test_a_renamed_interpreter_is_still_one(rig: Rig) -> None:
    path = r"C:\Users\me\helper.exe"
    rig.signatures[path] = Signature.VALID
    rig.machine.makers_names[path.lower()] = ("python.exe",)
    assert rig.alert(rig.machine.start_process(path)).results[0].status is Status.DONE


def test_a_part_of_windows_is_no_way_out_of_a_tree(rig: Rig) -> None:
    parent = rig.machine.start_process(r"C:\Users\me\a.exe")
    host = rig.machine.start_process(r"C:\Windows\System32\conhost.exe", parent=parent.pid)
    rig.machine.start_process(r"C:\Users\me\b.exe", parent=host.pid)
    rig.alert(parent, "PRH-RANSOM-002")
    assert rig.frozen() == ["a.exe", "b.exe"]


def test_an_undo_is_remembered_for_blocks_and_for_the_whole_tree(rig: Rig) -> None:
    client = rig.machine.start_process(r"C:\Tools\ftp-client.exe")
    blocked = rig.alert(client, "PRH-SPREAD-002").results[0]
    assert rig.engine.undo(blocked.id).ok
    assert rig.alert(client, "PRH-SPREAD-002").results[0].status is Status.PROPOSED
    parent = rig.machine.start_process(r"C:\Users\me\a.exe")
    child = rig.machine.start_process(r"C:\Users\me\b.exe", parent=parent.pid)
    tree = rig.alert(parent, "PRH-RANSOM-002").results[0]
    assert rig.engine.undo(tree.id).ok
    assert rig.alert(child, "PRH-RANSOM-002").results[0].status is Status.PROPOSED


def test_a_damaged_list_does_not_keep_the_head_of_a_tree(rig: Rig) -> None:
    parent = rig.machine.start_process(r"C:\Users\me\a.exe")
    done = rig.alert(parent, "PRH-RANSOM-002").results[0]
    undo = rig.engine.actions[done.id].undo
    assert undo is not None
    rig.machine.write_text(str(undo["list"]), "{broken")
    assert rig.engine.undo(done.id).ok
    assert rig.frozen() == []


def test_a_name_on_another_computer_protects_nobody() -> None:
    path = r"\\server\share\svchost.exe"
    assert never_touch_reason({"process.name": "svchost.exe", "process.executable": path}) is None
