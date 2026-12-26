# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The ransomware shield's second part (step 83a): the whole tree stands still, and events about
decoys are told apart."""

from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.decoys import Kind
from prohori.endpoint.os import FakeOS, ProcessEntry
from prohori.endpoint.pipeline import Response
from prohori.endpoint.policy import Policy, decide, parse_policy
from prohori.endpoint.response import ResponseEngine, Status
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore
from prohori.endpoint.service.decoywatch import DecoyWatch, what_happened
from prohori.schema import Alert, Event, Severity

HOME = "C:\\Users\\me\\"
DECOY = HOME + "Documents\\!01 Invoices.xlsx"
LURE = HOME + "Documents\\Passwords old.txt"
KNOWN = {DECOY.casefold(): Kind.DECOY, LURE.casefold(): Kind.LURE}


def _policy(action: str) -> Policy:
    book = {"id": "x", "when": {"rule": "PRH-*"}, "do": [action], "mode": "enforce"}
    policy, errors = parse_policy({"version": 1, "mode": "enforce", "playbooks": [book]})
    assert policy is not None, errors
    return policy


def _alert(machine: FakeOS, pid: int) -> Alert:
    entry = machine.process(pid)
    assert entry is not None
    assert entry.executable is not None
    now = machine.now()
    return Alert(
        detector_id="PRH-RANSOM-002",
        title="test",
        severity=Severity.CRITICAL,
        event_ids=("evt-1",),
        entities={"process.pid": str(pid), "process.executable": entry.executable},
        first_seen=now,
        last_seen=now,
    )


def test_the_whole_tree_stands_still_and_the_desktop_does_not(tmp_path: Path) -> None:
    machine = FakeOS()
    desktop = machine.start_process("C:\\Windows\\explorer.exe").pid
    editor = machine.start_process(
        HOME + "AppData\\Local\\Programs\\Code\\Code.exe", parent=desktop
    ).pid
    shell = machine.start_process(
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", parent=editor
    ).pid
    dropper = machine.start_process(HOME + "Downloads\\setup.exe", parent=shell).pid
    writer = machine.start_process(HOME + "Downloads\\work.exe", parent=dropper).pid
    helper = machine.start_process(HOME + "AppData\\Local\\Temp\\h.exe", parent=writer).pid
    second = machine.start_process(HOME + "Downloads\\work2.exe", parent=dropper).pid
    other = machine.start_process("C:\\Program Files\\mail.exe", parent=desktop).pid
    machine.advance(1)
    keys = MemoryKeyStore(b"t" * 32)
    log = AuditLog(tmp_path, clock=machine.now, keys=keys, fsync=False)
    with log:
        policy = _policy("suspend_process_tree")
        engine = ResponseEngine(machine, log, policy)
        alert = _alert(machine, writer)
        (result,) = engine.handle(Response(alert, decide(alert, policy))).results
        assert result.status is Status.DONE, result

        def frozen() -> set[int]:
            return {p.pid for p in machine.processes() if p.suspended}

        assert frozen() == {shell, dropper, writer, helper, second}
        assert other not in frozen()
        # The writer first: what it does counts, finding the others takes time.
        order = [getattr(c.args[0], "pid", 0) for c in machine.calls if c.name == "suspend_process"]
        assert order[0] == writer
        undone = engine.undo(result.id)
        assert undone.ok, undone.detail
        assert frozen() == set()
        assert "resumed 5 of 5" in undone.detail


def test_the_parent_is_frozen_although_the_system_hides_it_for_a_moment(tmp_path: Path) -> None:
    """In a live run the starter of the program at the decoys went on: Windows had refused to tell
    its path. And a program that is starting is in no list yet."""
    machine = FakeOS()
    desktop = machine.start_process("C:\\Windows\\explorer.exe").pid
    starter = machine.start_process(HOME + "Downloads\\work.exe", parent=desktop).pid
    writer = machine.start_process(HOME + "Downloads\\work.exe", parent=starter).pid
    late = machine.start_process(HOME + "Downloads\\more.exe", parent=starter).pid
    machine.advance(1)
    listed, looks = machine.processes, []

    def processes() -> list[ProcessEntry]:
        looks.append(1)
        found = [p for p in listed() if p.pid != late or len(looks) > 1]
        return [replace(p, executable=None) if p.pid == starter else p for p in found]

    machine.processes = processes  # type: ignore[method-assign]
    keys = MemoryKeyStore(b"t" * 32)
    log = AuditLog(tmp_path, clock=machine.now, keys=keys, fsync=False)
    with log:
        policy = _policy("suspend_process_tree")
        engine = ResponseEngine(machine, log, policy)
        alert = _alert(machine, writer)
        (result,) = engine.handle(Response(alert, decide(alert, policy))).results
        assert result.status is Status.DONE, result
        assert {p.pid for p in listed() if p.suspended} == {starter, writer, late}
        assert "resumed 3 of 3" in engine.undo(result.id).detail


def _event(path: str, action: str = "file.accessed", mask: str = "0x2", pid: int = 7) -> Event:
    return Event.model_validate(
        {
            "timestamp": "2026-12-25T09:00:00Z",
            "log_source": "windows-security",
            "event": {"action": action, "category": "file", "outcome": "success"},
            "file": {"path": path},
            "process": {"pid": pid, "executable": "C:\\x.exe", "name": "x.exe"},
            "extra": {"access_mask": mask},
            "raw": "made up",
        }
    )


@pytest.mark.parametrize(
    ("action", "mask", "kind", "expected"),
    [
        ("file.accessed", "0x2", Kind.DECOY, "changed"),
        ("file.accessed", "0x10000", Kind.LURE, "changed"),
        ("file.accessed", "0x1", Kind.LURE, "read"),
        ("file.accessed", "0x1", Kind.DECOY, None),
        ("file.accessed", "0x80", Kind.LURE, None),
        ("file.accessed", "nonsense", Kind.LURE, None),
        ("file.deleted", "", Kind.DECOY, "changed"),
        ("file.other", "0x2", Kind.DECOY, None),
    ],
)
def test_what_an_event_means(action: str, mask: str, kind: Kind, expected: str | None) -> None:
    assert what_happened(_event(DECOY, action, mask), kind) == expected


def test_only_events_about_decoys_are_marked() -> None:
    machine = FakeOS()
    known = dict(KNOWN)
    watch = DecoyWatch(lambda: known, machine.now, frozenset({99}))
    assert watch.feed([_event(DECOY)])[0].extra.get("decoy") is None  # not looked yet
    watch.look()
    assert watch.status() == {"decoy": 1, "lure": 1}
    events = [_event(DECOY.upper()), _event(HOME + "a.docx"), _event(DECOY, pid=99)]
    assert [e.extra.get("decoy") for e in watch.feed(events)] == ["changed", None, None]
    known.clear()  # deleted a moment ago; its event is still on the way
    watch.look()
    assert watch.feed([_event(DECOY)])[0].extra["decoy"] == "changed"


def test_a_look_that_fails_forgets_nothing() -> None:
    answers: list[Any] = [KNOWN, OSError("asleep")]

    def find() -> dict[str, Kind]:
        answer = answers.pop(0)
        if isinstance(answer, OSError):
            raise answer
        return dict(answer)

    watch = DecoyWatch(find, FakeOS().now)
    watch.look()
    watch.look()
    assert len(watch.known) == 2


def test_the_service_alerts_changes_in_place_and_opened_lures(tmp_path: Path) -> None:
    machine = FakeOS()
    keys = MemoryKeyStore(b"t" * 32)
    log = AuditLog(tmp_path, clock=machine.now, keys=keys, fsync=False)
    core = ServiceCore(machine, log, builtin(), decoys=lambda: KNOWN)
    with log:
        core.start()
        core.tick()
        watch = core.decoy_watch
        assert watch is not None
        assert watch._thread is not None
        watch._thread.join(10)
        for number, (path, mask) in enumerate(((DECOY, "0x2"), (LURE, "0x1"), (DECOY, "0x1"))):
            when = machine.now() + timedelta(seconds=number)
            changed = {"timestamp": when, "id": f"e{number}"}
            core.feed([_event(path, mask=mask).model_copy(update=changed)])
        assert [a["rule"] for a in core.recent] == ["PRH-RANSOM-002", "PRH-SPY-005"]
        assert core.status()["decoys"] == {"decoy": 1, "lure": 1}
