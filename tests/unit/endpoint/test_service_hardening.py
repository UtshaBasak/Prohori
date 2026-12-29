# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Security fixes through the service core (step 47b): jobs on their own thread, permissions,
the audit log, and fixes kept apart from containment. FakeOS and a fake hardener only (R8)."""

import threading
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records, verify
from prohori.endpoint.checkup import Status
from prohori.endpoint.checkup import checks as c
from prohori.endpoint.checkup.fixes import Setting
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, ErrorCode, LoopbackClient, ServiceCore
from tests.unit.endpoint.test_checkup_fixes import FakeHardener, weak_pc

KEY = MemoryKeyStore(b"h" * 32)
USER = Caller(user="S-1-5-21-1-1001", elevated=False, pid=4400)
ADMIN = Caller(user="S-1-5-21-1-1001", elevated=True, pid=4401)


class BlockingHardener(FakeHardener):
    """Holds every write until ``release`` is set, to show the service keeps working."""

    def __init__(self) -> None:
        super().__init__(values=weak_pc())
        self.release = threading.Event()
        self.writing = threading.Event()

    def write(self, setting: Setting, value: Any) -> None:
        self.writing.set()
        assert self.release.wait(10)
        super().write(setting, value)


class Rig:
    def __init__(self, folder: Path, hardener: FakeHardener | None = None) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.hardener = hardener or FakeHardener(values=weak_pc())
        self.status: Status | None = Status.OK
        self.log: AuditLog | None = None
        self.core = self.start()

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.log.close()
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=KEY, fsync=False)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            heartbeat_interval=timedelta(minutes=1),
            hardener=self.hardener,
            verify=lambda _id: self.status,
        )
        self.core.start()
        return self.core

    def close(self) -> None:
        if self.core.hardening is not None:
            self.core.hardening.wait(10)
        if self.log is not None:
            self.log.close()

    def client(self, caller: Caller = ADMIN) -> LoopbackClient:
        return LoopbackClient(self.core.handle, caller)

    def fix(self, fix_id: str, *, undo: bool = False) -> dict[str, Any]:
        answer = self.client().send("checkup_fix", id=fix_id, undo=undo)
        assert answer.ok, answer.message
        assert self.core.hardening is not None
        self.core.hardening.wait(10)
        status = self.client(USER).send("checkup_fixes").result
        job = next(j for j in status["jobs"] if j["job"] == answer.result["job"])
        assert not job["running"]
        return dict(job["result"])


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    made.close()


def test_a_fix_runs_as_a_job_and_is_recorded(rig: Rig) -> None:
    result = rig.fix("script-block-logging")
    assert result["outcome"] == "done"
    assert rig.hardener.values[c.REG_SCRIPT_BLOCK] == {"type": "dword", "data": 1}
    status = rig.client(USER).send("checkup_fixes").result
    assert [a["fix"] for a in status["in_effect"]] == ["script-block-logging"]
    assert status["running"] is None
    hardening = [r for r in read_records(rig.folder / "audit") if r["kind"] == "hardening"]
    assert [r["data"]["phase"] for r in hardening] == ["intent", "done"]
    assert hardening[0]["data"]["changes"][0]["previous"] is None
    assert verify(rig.folder / "audit", key=KEY.get_or_create()).ok


def test_fixing_needs_an_elevated_caller_and_a_known_fix(rig: Rig) -> None:
    denied = rig.client(USER).send("checkup_fix", id="autorun")
    assert denied.error is ErrorCode.NOT_PERMITTED
    unknown = rig.client().send("checkup_fix", id="defender-tamper")
    assert unknown.error is ErrorCode.NOT_FOUND
    bad = rig.client().send("checkup_fix", id="autorun", undo="yes")
    assert bad.error is ErrorCode.BAD_REQUEST
    assert rig.hardener.writes == []


def test_a_service_without_a_hardener_says_so(tmp_path: Path) -> None:
    machine = FakeOS()
    log = AuditLog(tmp_path / "audit", clock=machine.now, keys=KEY, fsync=False)
    core = ServiceCore(machine, log, builtin())
    answer = LoopbackClient(core.handle, ADMIN).send("checkup_fix", id="autorun")
    assert answer.error is ErrorCode.FAILED
    assert "cannot make security fixes" in answer.message
    log.close()


def test_the_service_keeps_working_while_a_fix_runs(tmp_path: Path) -> None:
    hardener = BlockingHardener()
    rig = Rig(tmp_path, hardener)
    started = rig.client().send("checkup_fix", id="firewall")
    assert started.ok
    assert hardener.writing.wait(5)
    # The fix is stuck in Windows; events, ticks and status still go through.
    rig.core.feed([])
    rig.core.tick()
    status = rig.client(USER).send("status")
    assert status.ok
    fixes = rig.client(USER).send("checkup_fixes").result
    assert fixes["running"]["fix"] == "firewall"
    busy = rig.client().send("checkup_fix", id="autorun")
    assert busy.error is ErrorCode.FAILED
    assert "another fix is running" in busy.message
    hardener.release.set()
    assert rig.core.hardening is not None
    rig.core.hardening.wait(10)
    assert rig.client(USER).send("checkup_fixes").result["running"] is None
    rig.close()


def test_fixes_survive_a_restart_and_are_not_containment(rig: Rig) -> None:
    rig.fix("remote-registry")
    rig.core.on_stop("test")
    core = rig.start()
    status = rig.client(USER).send("checkup_fixes").result
    assert [a["fix"] for a in status["in_effect"]] == ["remote-registry"]
    # Releasing containment and the response journal never touch hardening.
    assert rig.client().send("release_all").ok
    assert core.engine.in_effect() == []
    assert rig.hardener.values[c.REG_REMOTE_REGISTRY] == {"type": "dword", "data": 4}
    assert core.status()["journal_problems"] == []
    undone = rig.fix("remote-registry", undo=True)
    assert undone["outcome"] == "undone"
    assert rig.hardener.values[c.REG_REMOTE_REGISTRY] == {"type": "dword", "data": 2}


def test_a_refused_fix_writes_nothing(rig: Rig) -> None:
    rig.hardener.version = rig.hardener.version.__class__("Core", 26300, 1)
    result = rig.fix("asr-rules")
    assert result["outcome"] == "refused"
    assert not [r for r in read_records(rig.folder / "audit") if r["kind"] == "hardening"]


@pytest.mark.parametrize("ending", ["done", "already", "crash"])
def test_every_fix_asks_for_a_new_look_before_it_counts_as_finished(rig: Rig, ending: str) -> None:
    assert rig.core.hardening is not None
    running = []
    if ending == "already":
        rig.fix("script-block-logging")
    rig.core.hardening.after = lambda: running.append(rig.core.hardening.running() is not None)  # type: ignore[union-attr]
    if ending == "crash":
        rig.core.hardening.fixer.apply = lambda _fix: 1 / 0  # type: ignore[method-assign,assignment,return-value]
    result = rig.fix("script-block-logging")
    assert result["outcome"] == ("failed" if ending == "crash" else ending)
    assert running == [True]
