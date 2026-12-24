# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Programs are judged by where they came from (step 63b)."""

from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS, ProcessEntry
from prohori.endpoint.os.provenance import Mark, Origin, Signature
from prohori.endpoint.response import UndoReason
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore
from prohori.endpoint.service.contain import Contain, contain
from prohori.endpoint.service.trust import judge

TOOL = "C:\\Users\\me\\AppData\\Local\\Temp\\tool.exe"
FAKE = "C:\\Users\\me\\AppData\\Roaming\\RuntimeBroker.exe"
DOWNLOADED = Origin(Mark(3, "https://files.example/tool.exe"), Signature.NONE, 4)
HOLD = """version: 1
mode: enforce
playbooks:
  - id: quarantine-untrusted
    when: {rule: [PRH-WIN-019, PRH-WIN-020]}
    do: [suspend_process]
    mode: enforce
"""


@pytest.mark.parametrize(
    ("path", "signature", "origin", "points", "untrusted"),
    [
        (TOOL, Signature.VALID, None, 2, False),
        (TOOL, Signature.VALID, DOWNLOADED, 4, False),
        (TOOL, Signature.UNKNOWN, None, 2, False),
        ("D:\\Tools\\tool.exe", Signature.NONE, None, 3, False),
        ("D:\\Tools\\tool.exe", Signature.NONE, DOWNLOADED, 5, True),
        (TOOL, Signature.NONE, None, 5, True),
        (TOOL, Signature.UNTRUSTED, DOWNLOADED, 7, True),
        (FAKE, Signature.NONE, None, 9, True),
        (FAKE, Signature.VALID, None, 2, False),
        ("D:\\x\\svchost.exe", Signature.BROKEN, None, 7, True),
        ("C:\\Windows\\Temp\\dwm.exe", Signature.NONE, None, 9, True),
    ],
)
def test_the_points(
    path: str, signature: Signature, origin: Origin | None, points: int, untrusted: bool
) -> None:
    trust = judge(path, signature, origin)
    assert (trust.points, trust.untrusted) == (points, untrusted)
    assert len(trust.reasons) == len(set(trust.reasons))
    assert trust.imitates_windows == (path != TOOL and points >= 7)


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.policy = folder / "policy.yml"
        self.policy.write_text("version: 1\n", encoding="utf-8")
        self.signatures: dict[str, Signature] = {}
        self.origins: dict[str, Origin] = {}
        self.checked: list[str] = []
        self.log: AuditLog | None = None
        self.core = self.start()

    def origin(self, path: str) -> Origin | None:
        return self.origins.get(path)

    def digest(self, path: str) -> str:
        return ""

    def signature(self, path: str) -> Signature:
        self.checked.append(path)
        if path.endswith("broken.exe"):
            raise OSError("no")
        return self.signatures.get(path, Signature.NONE)

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.log.close()
        keys = MemoryKeyStore(b"t" * 32)
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(
            self.machine, self.log, builtin(), policy_file=self.policy, programs=self
        )
        self.core.start()
        return self.core

    def run(self, path: str) -> ProcessEntry:
        self.machine.advance(timedelta(minutes=5).total_seconds())
        entry = self.machine.start_process(path)
        self.core.feed(self.machine.take_events())
        now = self.machine.process(entry.pid)
        assert now is not None
        return now

    def alerts(self) -> list[tuple[str, str]]:
        found: list[dict[str, Any]] = [
            r["data"] for r in read_records(self.folder / "audit") if r["kind"] == "alert"
        ]
        return [(a["rule"], a["entities"].get("process.executable", "")) for a in found]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    if made.log is not None:
        made.log.close()


def test_an_untrusted_program_is_alerted_once_also_after_a_restart(rig: Rig) -> None:
    rig.run(TOOL)
    rig.run(TOOL.upper())
    rig.start()
    assert not rig.run(TOOL).suspended
    assert rig.alerts() == [("PRH-WIN-019", TOOL)]
    assert rig.checked == [TOOL]


def test_an_imitation_of_windows_is_told_apart(rig: Rig) -> None:
    rig.run(FAKE)
    assert rig.alerts() == [("PRH-WIN-020", FAKE)]


def test_installed_and_signed_programs_are_quiet(rig: Rig) -> None:
    rig.signatures[TOOL] = Signature.VALID
    for path in (TOOL, "C:\\Windows\\System32\\svchost.exe", "C:\\Program Files\\A\\a.exe"):
        rig.run(path)
    assert rig.alerts() == []
    assert rig.checked == [TOOL]  # installed programs are not even read


def test_a_downloaded_program_is_asked_about_by_one_rule_only(rig: Rig) -> None:
    rig.origins[TOOL] = DOWNLOADED
    rig.run(TOOL)
    assert rig.alerts() == [("PRH-WIN-018", TOOL)]


def test_what_cannot_be_checked_is_looked_at_again(rig: Rig) -> None:
    rig.signatures[TOOL] = Signature.UNKNOWN
    rig.run(TOOL)
    rig.run("C:\\Temp\\broken.exe")
    assert rig.alerts() == []
    rig.signatures[TOOL] = Signature.NONE
    rig.run(TOOL)
    assert rig.alerts() == [("PRH-WIN-019", TOOL)]


def test_a_held_program_is_held_again_until_it_is_let_go(rig: Rig) -> None:
    rig.policy.write_text(HOLD, encoding="utf-8")
    rig.start()
    first = rig.run(TOOL)
    assert first.suspended
    rig.machine.end_process(first.pid)
    second = rig.run(TOOL)
    assert second.suspended
    caller = Caller(user="S-1-5-21-1-1001", elevated=True, pid=4401)
    assert rig.core.trust is not None
    action = next(reversed(rig.core.trust.held))
    assert LoopbackClient(rig.core.handle, caller).send("undo", id=action).ok
    assert not rig.run(TOOL).suspended
    rig.start()
    assert not rig.run(TOOL).suspended


def test_held_then_quarantined_after_a_yes_then_restored(rig: Rig) -> None:
    rig.policy.write_text(HOLD, encoding="utf-8")
    rig.start()
    rig.machine.write_file(TOOL, by=4312)
    held = rig.run(TOOL)
    assert held.suspended
    # What `prohori help-me` does after the user's yes (step 61b).
    results = contain(rig.core.engine, Contain.SET_ASIDE, [held.ref])
    assert all(r["ok"] for r in results), results
    assert not rig.machine.file_exists(TOOL)
    moved = next(r["id"] for r in results if r["action"] == "quarantine_file")
    rig.core.engine.undo(moved, UndoReason.USER)
    assert rig.machine.file_exists(TOOL)
