# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Limits for processor time and memory (step 68), on a fake PC."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS, ProcessEntry
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore

BURNER = "C:\\Users\\me\\burn.exe"
GAME = "C:\\Games\\game.exe"
POLICY = """version: 1
mode: {mode}
allow:
  - id: games
    rule: PRH-LIMIT-001
    match: {{process.executable: 'C:\\Games\\game.exe'}}
    reason: a game may use the whole PC
    owner: me
    expires: 2099-01-01
quotas:
  - id: slow-down
    process: '*'
    cpu_percent: 80
    for: 1m
    do: [lower_priority]
  - id: stop
    process: '*'
    cpu_percent: 80
    memory_mb: 4096
    for: 5m
    do: [suspend_process]
"""


class Rig:
    def __init__(self, folder: Path, mode: str = "enforce") -> None:
        self.machine = FakeOS()
        self.folder = folder
        policy = folder / "policy.yml"
        policy.write_text(POLICY.format(mode=mode), encoding="utf-8")
        keys = MemoryKeyStore(b"q" * 32)
        self.log = AuditLog(folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(self.machine, self.log, builtin(), policy_file=policy)
        self.core.start()

    def run(self, entry: ProcessEntry, seconds: int, share: float, memory_mb: int = 100) -> None:
        """Let ``entry`` use ``share`` of the PC, with a sample every 10 seconds."""
        for _ in range(seconds // 10):
            self.machine.advance(10)
            self.machine.use(entry.pid, cpu_seconds=10 * share, memory_bytes=memory_mb * 1024**2)
            assert self.core.quota_watch is not None
            self.core.quota_watch.run("every")

    def alerts(self) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == "alert"]

    def done(self) -> list[str]:
        records = [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == "action"]
        return [str(r["action"]) for r in records if r.get("phase") == "intent"]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    made.log.close()


def test_a_burning_program_is_slowed_down_then_frozen_then_let_go(rig: Rig) -> None:
    burner = rig.machine.start_process(BURNER)
    rig.run(burner, 60, 0.95)
    assert rig.done() == []  # not a whole minute between the first and the last sample
    rig.run(burner, 20, 0.95)
    assert rig.done() == ["lower_priority"]
    rig.run(burner, 240, 0.95)
    assert rig.done() == ["lower_priority", "suspend_process"]
    assert len(rig.alerts()) == 2
    assert rig.alerts()[0]["entities"]["extra.quota"] == "slow-down"
    held = rig.machine.process(burner.pid)
    assert held is not None
    assert held.suspended
    record = next(a for a in rig.core.engine.in_effect() if a.action == "suspend_process")
    caller = Caller(user="S-1-5-21-1-1001", elevated=True, pid=45)
    assert LoopbackClient(rig.core.handle, caller).send("undo", id=record.id).ok


def test_short_bursts_and_ordinary_work_are_left_alone(rig: Rig) -> None:
    worker = rig.machine.start_process(BURNER)
    for _ in range(6):
        rig.run(worker, 40, 1.0)
        rig.run(worker, 40, 0.1)
    assert rig.alerts() == []


def test_it_is_told_again_only_after_it_was_below(rig: Rig) -> None:
    burner = rig.machine.start_process(BURNER)
    rig.run(burner, 200, 0.95)
    assert len(rig.alerts()) == 1
    rig.run(burner, 120, 0.0)
    rig.run(burner, 80, 0.95)
    assert [a["entities"]["extra.quota"] for a in rig.alerts()] == ["slow-down"] * 2


def test_memory_counts_too(rig: Rig) -> None:
    eater = rig.machine.start_process(BURNER)
    rig.run(eater, 290, 0.0, memory_mb=5000)
    rig.run(eater, 10, 0.0, memory_mb=100)
    rig.run(eater, 300, 0.0, memory_mb=5000)
    assert rig.done() == []
    rig.run(eater, 20, 0.0, memory_mb=5000)
    assert rig.done() == ["suspend_process"]


def test_an_allowed_game_is_not_touched(rig: Rig) -> None:
    game = rig.machine.start_process(GAME)
    rig.run(game, 400, 1.0)
    assert rig.done() == []


def test_a_pause_breaks_the_measurement(rig: Rig) -> None:
    burner = rig.machine.start_process(BURNER)
    rig.run(burner, 50, 0.95)
    rig.machine.advance(3600)  # the PC slept
    rig.run(burner, 50, 0.95)
    assert rig.alerts() == []


def test_a_reading_without_the_program_does_not_begin_again(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows refuses a look at a process now and then. What it used meanwhile still counts."""
    burner = rig.machine.start_process(BURNER)
    rig.machine.start_process(GAME)  # so that the reading itself is not empty
    everything = rig.machine.resource_use
    for _ in range(4):
        rig.run(burner, 10, 0.95)
        with monkeypatch.context() as missing:
            missing.setattr(
                rig.machine,
                "resource_use",
                lambda: [use for use in everything() if use.ref != burner.ref],
            )
            rig.run(burner, 10, 0.95)
    assert rig.done() == ["lower_priority"]


def test_a_program_that_has_ended_is_forgotten(rig: Rig) -> None:
    burner, game = rig.machine.start_process(BURNER), rig.machine.start_process(GAME)
    rig.run(burner, 20, 0.1)
    rig.machine.end_process(burner.pid)
    rig.run(game, 120, 0.1)
    assert rig.core.quota_watch is not None
    assert rig.core.quota_watch.status()["measured"] == 2  # the game, for both quotas


def test_windows_own_programs_are_not_measured(rig: Rig) -> None:
    defender = next(p for p in rig.machine.processes() if p.name == "MsMpEng.exe")
    rig.run(defender, 400, 1.0)
    assert rig.alerts() == []


def test_the_policys_mode_is_the_ceiling(tmp_path: Path) -> None:
    rig = Rig(tmp_path, mode="ask")
    burner = rig.machine.start_process(BURNER)
    rig.run(burner, 100, 0.95)
    assert rig.done() == []
    assert len(rig.core.engine.proposals) == 1
    rig.log.close()


def test_without_quotas_nothing_is_read(tmp_path: Path) -> None:
    machine = FakeOS()
    keys = MemoryKeyStore(b"q" * 32)
    log = AuditLog(tmp_path / "audit", clock=machine.now, keys=keys, fsync=False)
    core = ServiceCore(machine, log, builtin())
    core.start()
    for _ in range(5):
        machine.advance(60)
        core.tick()
    assert "resource_use" not in {c.name for c in machine.calls}
    log.close()


@pytest.mark.parametrize(("window", "every"), [("10s", 5), ("1m", 15), ("10m", 30)])
def test_how_often_it_looks(rig: Rig, window: str, every: int) -> None:
    text = f"""version: 1
quotas:
  - {{id: a, process: '*', cpu_percent: 80, for: {window}, do: [alert]}}
"""
    (rig.folder / "policy.yml").write_text(text, encoding="utf-8")
    rig.core.reload_policy()
    rig.core.quota_watch.due(rig.machine.now())
    assert rig.core.quota_watch.every.total_seconds() == every
