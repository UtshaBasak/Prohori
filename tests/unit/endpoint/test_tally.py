# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The summary of the last days (step 80c)."""

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import service as service_cli
from prohori.endpoint import tally
from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS
from prohori.endpoint.policy import Action
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore
from prohori.endpoint.service.messages import Kind, Shown, Telling

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
USER = Caller(user="S-1-5-21-1-1001", elevated=False, pid=4400)


def _record(kind: str, data: dict[str, Any], ago: timedelta = timedelta()) -> dict[str, Any]:
    return {"kind": kind, "data": data, "time": (NOW - ago).isoformat()}


def _alert(rule: str = "PRH-EXEC-006", severity: str = "high", days: int = 0) -> dict[str, Any]:
    data = {"rule": rule, "severity": severity, "title": f"About {rule}"}
    return _record("alert", data, timedelta(days=days))


def _counted(*records: dict[str, Any]) -> tally.Tally:
    made = tally.Tally()
    made.load(records)
    return made


def test_five_lines_about_a_busy_week() -> None:
    made = _counted(
        _record("heartbeat", {"phase": "start"}, timedelta(days=2)),
        _record("heartbeat", {"phase": "start", "gap": {"seconds": 900}}, timedelta(days=1)),
        *(_alert(days=n) for n in (0, 1, 1)),
        _alert("PRH-STORY-001", "critical"),
        _record("action", {"id": "act-1", "action": "suspend_process", "phase": "intent"}),
        _record("action", {"id": "act-1", "phase": "done"}),
        _record("action", {"id": "act-2", "action": "block_address", "phase": "intent"}),
        _record("action", {"id": "act-2", "phase": "failed"}),
        _record("proposal", {"id": "prop-9", "phase": "expired"}),
    )
    found = made.summary(NOW, 7) | {"in_effect": 1, "waiting": 2, "attention": 3}
    effect = "Still in effect: 1 (prohori respond list)."
    assert tally.lines(found) == [
        "Watched on 2 of 7 days. 1 time Prohori was ended without notice.",
        "4 alerts: 1 critical, 3 high. Most often: About PRH-EXEC-006 (3).",
        f"Prohori acted: 1 program frozen. 1 action failed. {effect}",
        "2 questions wait for you (prohori respond waiting). 1 closed without an answer.",
        "3 settings need attention (prohori checkup).",
    ]


def test_five_lines_about_a_quiet_day() -> None:
    lines = tally.lines(_counted().summary(NOW, 1) | {"attention": 0})
    assert lines == [
        "Watched on 0 of 1 day.",
        "No alerts.",
        "Prohori changed nothing.",
        "No question waits for you.",
        "The security settings of this PC are in order.",
    ]


def test_only_the_days_asked_about_count() -> None:
    made = _counted(*(_alert(days=n) for n in range(40, -1, -1)))
    assert made.summary(NOW, 1)["alerts"]["high"] == 1
    assert made.summary(NOW, 7)["alerts"]["high"] == 7
    assert made.summary(NOW, 31)["alerts"]["high"] == 31
    assert len(made.days) == tally.KEPT_DAYS
    made.load([_alert(days=39)])  # a clock set back brings no old day in again
    assert date(2026, 11, 16) not in made.days


@pytest.mark.parametrize(
    "record",
    [
        {},
        {"kind": "alert", "data": None, "time": NOW.isoformat()},
        {"kind": "alert", "data": {}, "time": "yesterday"},
        {"kind": "alert", "data": {"severity": "huge", "rule": "X"}, "time": NOW.isoformat()},
        {"kind": "alert", "data": {"severity": "high"}, "time": "2026-12-25T12:00:00"},
        {"kind": "action", "data": {"phase": "done", "id": "act-7"}, "time": NOW.isoformat()},
    ],
)
def test_a_broken_record_counts_nothing(record: dict[str, Any]) -> None:
    found = _counted(record).summary(NOW, 7)
    assert not any(found["alerts"].values())
    assert found["done"] == {}


def test_every_action_has_words() -> None:
    assert set(tally.WORDS) == set(Action) - {Action.ALERT}


# ---------------------------------------------------------------------- in the service


class Rig:
    def __init__(self, folder: Path, policy: str = "version: 1\n") -> None:
        self.machine, self.folder, self.told = FakeOS(), folder, list[Telling]()
        (folder / "policy.yml").write_text(policy, encoding="utf-8")
        self.core = self.start()

    def start(self) -> ServiceCore:
        keys = MemoryKeyStore(b"t" * 32)
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            policy_file=self.folder / "policy.yml",
            screen=lambda _telling: Shown.READ,
        )
        messages = self.core.messages
        assert messages is not None
        messages._start = lambda: None  # type: ignore[method-assign]  # steps by hand

        def show(telling: Telling) -> Shown:
            self.told.append(telling)
            return Shown.READ

        messages._show = show
        self.core.start()
        return self.core

    def restart(self) -> None:
        self.core.on_stop("test")
        self.log.close()
        self.start()

    def day(self) -> None:
        self.machine.advance(24 * 3600)
        self.core.tick()
        assert self.core.messages is not None
        self.core.messages.step()


def test_once_a_week_and_not_again_after_a_restart(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    try:
        for _ in range(6):
            rig.day()
        assert rig.told == []
        rig.day()
        (week,) = rig.told
        assert week.notes[0].kind is Kind.SUMMARY
        assert "Your week with Prohori" in week.text
        assert "Watched on 7 of 7 days." in week.text
        rig.restart()
        for _ in range(6):
            rig.day()
        assert len(rig.told) == 1
        rig.day()
        assert len(rig.told) == 2
    finally:
        rig.log.close()


def test_the_policy_turns_the_week_off(tmp_path: Path) -> None:
    rig = Rig(tmp_path, "version: 1\nmessages: {weekly: false}\n")
    try:
        for _ in range(9):
            rig.day()
        assert rig.told == []
    finally:
        rig.log.close()


def test_the_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = Rig(tmp_path)
    client = LoopbackClient(rig.core.handle, USER)
    monkeypatch.setattr(service_cli, "connect_service", lambda: client)
    runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
    try:
        said = runner.invoke(app, ["summary"])
        assert said.exit_code == 0, said.output
        assert len(said.output.strip().splitlines()) == 6
        found = json.loads(runner.invoke(app, ["summary", "--days", "1", "-f", "json"]).output)
        assert found["days_watched"] == 1
        assert found["waiting"] == 0
        for days in (0, 32, True, "7"):
            assert not client.send("summary", days=days).ok
        # What was counted while it was written is what a fresh reading counts.
        fresh = tally.Tally()
        fresh.load(read_records(tmp_path / "audit"))
        assert fresh.summary(rig.machine.now(), 7) == rig.core.tally.summary(rig.machine.now(), 7)
        monkeypatch.setattr(service_cli, "connect_service", lambda: None)
        assert runner.invoke(app, ["summary"]).exit_code == 1
        there = runner.invoke(app, ["summary", "--dir", str(tmp_path / "audit")])
        assert there.exit_code == 0
        assert runner.invoke(app, ["summary", "--dir", str(tmp_path / "none")]).exit_code == 2
    finally:
        rig.log.close()
