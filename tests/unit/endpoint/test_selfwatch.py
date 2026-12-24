# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Attacks on Prohori itself (step 75c), on ``FakeOS``."""

from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore

STRICT = """\
version: 1
mode: enforce
playbooks:
  - id: scripts
    when: {rule: 'PRH-EXEC-*'}
    do: [suspend_process]
    mode: enforce
  - id: calls
    when: {rule: 'PRH-C2-*'}
    do: [suspend_process]
    mode: ask
"""
LOOSE = """\
version: 1
mode: ask
allow:
  - id: my-tool
    rule: PRH-EXEC-006
    reason: my own tool
    owner: me
    expires: 2027-12-31
    match: {process.executable: 'C:\\tools\\mine.exe'}
playbooks:
  - id: scripts
    when: {rule: 'PRH-EXEC-*'}
    do: [suspend_process]
    mode: ask
"""


class Rig:
    def __init__(self, folder: Path, policy: str = STRICT) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.booted: datetime | None = self.machine.now() - timedelta(hours=1)
        self.channels: list[dict[str, Any]] = [
            {"name": "Security", "state": "reading", "note": None, "dropped": 0},
            {"name": "Sysmon", "state": "missing", "note": None, "dropped": 0},
        ]
        self.log: AuditLog | None = None
        self.policy(policy)
        self.core = self.start()

    def policy(self, text: str) -> None:
        (self.folder / "policy.yml").write_text(text, encoding="utf-8")

    def _booted(self) -> datetime:
        if self.booted is None:
            msg = "not told"
            raise OSError(msg)
        return self.booted

    def start(self) -> ServiceCore:
        """Without a stop before it: the old one was ended."""
        if self.log is not None:
            self.log.close()
        keys = MemoryKeyStore(b"i" * 32)
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            policy_file=self.folder / "policy.yml",
            booted=self._booted,
        )
        self.core.sensor_status = lambda: {"channels": [dict(c) for c in self.channels]}
        self.core.start()
        return self.core

    def tick(self, seconds: float = 10) -> None:
        self.machine.advance(seconds)
        self.core.tick()

    def alerts(self) -> list[str]:
        records = read_records(self.folder / "audit")
        return [r["data"]["rule"] for r in records if r["kind"] == "alert"]

    def last(self) -> dict[str, Any]:
        found = [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == "self"]
        return dict(found[-1])


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    if made.log is not None:
        made.log.close()


def test_an_ended_service_is_told_at_its_next_start(rig: Rig) -> None:
    rig.machine.advance(5)
    rig.start()
    assert rig.alerts() == ["PRH-SELF-005"]


@pytest.mark.parametrize("last", ["stop", "sleep"])
def test_a_stop_and_sleep_are_no_attack(rig: Rig, last: str) -> None:
    if last == "stop":
        rig.core.on_stop("user")
    else:
        rig.core.on_power("sleep")
    rig.machine.advance(5)
    rig.start()
    assert rig.alerts() == []


def test_a_power_cut_is_no_attack_and_neither_is_not_knowing(rig: Rig) -> None:
    rig.machine.advance(600)
    rig.booted = rig.machine.now() - timedelta(seconds=30)
    rig.start()
    rig.booted = None
    rig.start()
    assert rig.alerts() == []


def test_a_policy_that_lets_more_through_is_told_with_its_changes(rig: Rig) -> None:
    rig.core.on_stop("user")
    rig.policy(LOOSE)
    rig.start()
    assert rig.alerts() == ["PRH-SELF-004"]
    assert rig.last()["policy"]["mode"] == "ask"
    rig.core.reload_policy()
    rig.policy(STRICT)
    rig.core.reload_policy()  # stricter again
    assert rig.alerts() == ["PRH-SELF-004"]
    rig.policy("version: 1\nmode: observe\n")
    rig.core.reload_policy()
    assert rig.alerts() == ["PRH-SELF-004"] * 2


def test_the_changes_are_named() -> None:
    import yaml

    from prohori.endpoint.policy import parse_policy
    from prohori.endpoint.service.selfwatch import summary, weaker

    strict, errors = parse_policy(yaml.safe_load(STRICT))
    assert strict is not None, errors
    loose, errors = parse_policy(yaml.safe_load(LOOSE))
    assert loose is not None, errors
    assert weaker(summary(strict), loose) == [
        "mode enforce -> ask",
        "playbook scripts: enforce -> ask",
        "playbook calls is gone",
        "allowed now: my-tool",
    ]
    assert weaker(summary(loose), strict) == []


def test_dropped_events_are_told_once_an_hour(rig: Rig) -> None:
    rig.tick()
    rig.channels[0]["dropped"] = 40
    rig.tick()
    rig.channels[0]["dropped"] = 90
    rig.tick()
    assert rig.alerts() == ["PRH-SELF-002"]
    rig.tick(3600)
    assert rig.alerts() == ["PRH-SELF-002"] * 2
    rig.tick(3600)
    assert rig.alerts() == ["PRH-SELF-002"] * 2


def test_a_log_that_falls_silent_is_told_once_until_it_is_back(rig: Rig) -> None:
    rig.tick()
    rig.channels[0]["state"] = "failed"
    rig.tick()
    rig.channels[0]["state"] = "reading"  # the event log was restarted
    rig.tick()
    assert rig.alerts() == []
    rig.channels[0]["state"] = "disabled"
    for _ in range(6):
        rig.tick()
    assert rig.alerts() == ["PRH-SELF-003"]  # and nothing about Sysmon, which was never there
    rig.channels[0]["state"] = "reading"
    rig.tick()
    rig.channels[0]["state"] = "missing"
    for _ in range(6):
        rig.tick()
    assert rig.alerts() == ["PRH-SELF-003"] * 2


def test_a_summary_of_another_version_is_replaced(rig: Rig) -> None:
    rig.core.self_watch.policy = {"mode": "x", "playbooks": {}, "allow": [], "quotas": []}
    rig.core.reload_policy()
    assert rig.alerts() == []
    assert rig.last()["policy"]["mode"] == "enforce"
