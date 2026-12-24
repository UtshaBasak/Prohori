# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Camera and microphone (step 70), on made-up notes; no test reads this PC or opens a device."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli.app import app
from prohori.endpoint import senses
from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.scenario import builtin
from prohori.endpoint.senses import Sense, Use, moment, newest_first, use_of
from prohori.endpoint.service import ServiceCore

BAD = "C:\\Users\\me\\AppData\\Roaming\\h.exe"
MEET = "C:\\Program Files\\Meet\\meet.exe"
STORE_APP = "Microsoft.WindowsCamera_8wekyb3d8bbwe"
T0 = datetime(2026, 12, 24, 9, tzinfo=UTC)
FREEZE = """version: 1
mode: enforce
playbooks:
  - id: spy
    when: {rule: PRH-SPY-003}
    do: [suspend_process]
    mode: enforce
"""


def test_windows_notes_are_understood() -> None:
    ticks = 134_120_592_000_000_000
    began = moment(ticks)
    assert began is not None
    assert began.year == 2026
    assert [moment(x) for x in (0, None, "x", -5, 2**63 * 100)] == [None] * 5
    used = use_of(Sense.CAMERA, "C:#Program Files#Meet#meet.exe", {"LastUsedTimeStart": ticks})
    assert used is not None
    assert (used.program, used.ended, used.desktop) == (MEET, None, True)
    assert use_of(Sense.CAMERA, STORE_APP, {"Value": "Allow"}) is None


def use(program: str, minute: int, sense: Sense = Sense.CAMERA, *, on: bool = False) -> Use:
    began = T0 + timedelta(minutes=minute)
    return Use(sense, program, began, None if on else began + timedelta(minutes=1))


def test_what_is_in_use_now_comes_first() -> None:
    uses = newest_first([use(MEET, 1), use(BAD, 0, on=True), use(STORE_APP, 2)])
    assert [u.program for u in uses] == [BAD, STORE_APP, MEET]


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.uses: list[Use] = []
        (folder / "policy.yml").write_text(FREEZE, encoding="utf-8")
        self.log: AuditLog | None = None
        self.core = self.start()

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.log.close()
        keys = MemoryKeyStore(b"c" * 32)
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            policy_file=self.folder / "policy.yml",
            senses=lambda: list(self.uses),
            startup_signature=lambda _path: Signature.NONE,
        )
        self.core.start()
        return self.core

    def look(self) -> None:
        self.machine.advance(5)
        assert self.core.sense_watch is not None
        self.core.sense_watch.run("every")

    def alerts(self) -> list[str]:
        records = read_records(self.folder / "audit")
        return [r["data"]["rule"] for r in records if r["kind"] == "alert"]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    if made.log is not None:
        made.log.close()


def test_an_unknown_program_at_the_camera_is_alerted_each_time_and_frozen(rig: Rig) -> None:
    rig.look()
    spy = rig.machine.start_process(BAD)
    rig.uses = [use(BAD, 1, on=True)]
    rig.look()
    rig.look()
    assert rig.alerts() == ["PRH-SPY-003"]
    held = rig.machine.process(spy.pid)
    assert held is not None
    assert held.suspended
    rig.uses = [use(BAD, 1)]  # it stopped: no new use
    rig.look()
    rig.uses = [use(BAD, 9, on=True)]
    rig.look()
    assert rig.alerts() == ["PRH-SPY-003"] * 2


def test_an_installed_program_is_told_once_for_each_device(rig: Rig) -> None:
    rig.uses = [use(STORE_APP, 0)]
    rig.look()  # the baseline
    for minute in range(1, 5):
        rig.uses = [use(MEET, minute), use(STORE_APP, minute)]
        rig.look()
    rig.start()
    rig.uses = [use(MEET, 20), use(MEET, 21, Sense.MICROPHONE)]
    rig.look()
    assert rig.alerts() == ["PRH-SPY-004"] * 2


def test_an_update_in_a_new_folder_is_no_first_use(rig: Rig) -> None:
    old, new = (f"C:\\Program Files\\Chat\\app-1.0.{n}\\chat.exe" for n in (9, 10))
    rig.uses = [use(old, 0)]
    rig.look()
    for minute in (5, 6):
        rig.uses = [use(new, minute), use(old, 0)]
        rig.look()
    assert rig.alerts() == []


def test_a_look_that_fails_is_no_baseline(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    watch = rig.core.sense_watch
    assert watch is not None

    def broken() -> list[Use]:
        raise OSError("no")

    monkeypatch.setattr(watch, "look", broken)
    watch.run("start")
    monkeypatch.setattr(watch, "look", lambda: [use(MEET, 0)])
    rig.look()
    assert rig.alerts() == []


def test_the_command(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
    found: list[Use] = []
    monkeypatch.setattr(senses, "read", lambda: found)
    assert "no note" in runner.invoke(app, ["senses"]).output
    found += [use(BAD, 1, on=True), use(MEET, 0, Sense.MICROPHONE)]
    shown = runner.invoke(app, ["senses"]).output
    assert "in use NOW" in shown
    assert f"microphone: {MEET}" in shown
    data: dict[str, Any] = json.loads(runner.invoke(app, ["senses", "-f", "json"]).stdout)
    assert [u["ended"] is None for u in data["uses"]] == [True, False]


def test_tests_cannot_read_the_pc() -> None:
    with pytest.raises(AssertionError, match="made-up"):
        senses.read()
