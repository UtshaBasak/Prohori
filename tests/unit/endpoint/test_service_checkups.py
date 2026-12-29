# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The daily checkup in the service (step 47c): baselines, drops, what is left out, the audit
log checking itself, scheduling and the pipe. FakeOS and scripted facts only (R8)."""

import threading
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.audit.log import CURRENT
from prohori.endpoint.checkup import Facts, Status, run_checks
from prohori.endpoint.checkup import checks as c
from prohori.endpoint.checkup.model import Reason, Unreadable
from prohori.endpoint.checkup.watch import AGEING, carry, drop_event, drops, rated
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore
from prohori.parsers.windows_security import WindowsSecurityParser
from tests.unit.endpoint.sensor_fakes import T0, event_xml
from tests.unit.endpoint.test_checkup import facts, reg

KEY = MemoryKeyStore(b"c" * 32)
USER = Caller(user="S-1-5-21-1-1001", elevated=False, pid=4400)
FIREWALL_OFF = {
    "firewall": [
        {"Name": n, "Enabled": "False", "LogBlocked": "True"}
        for n in ("Domain", "Private", "Public")
    ]
}
SCRIPT_BLOCK_OFF = {reg(c.REG_SCRIPT_BLOCK): None}
REALTIME_OFF_STATUS = {
    "AMServiceEnabled": True,
    "AntivirusEnabled": True,
    "RealTimeProtectionEnabled": False,
    "IsTamperProtected": True,
    "AntivirusSignatureAge": 0,
    "AMRunningMode": "Normal",
}


class Rig:
    def __init__(self, folder: Path, **options: Any) -> None:
        self.machine = FakeOS(start=T0)
        self.folder = folder
        self.facts: Facts = facts()
        self.failure: Exception | None = None
        #: Set by tests whose own local reader stands in for "read from this prompt".
        self.reading_here = False
        self.gate: threading.Event | None = None
        self.reading = threading.Event()
        self.options = options
        self.log: AuditLog | None = None
        self.core = self.start()

    def read(self) -> Facts:
        self.reading.set()
        if self.gate is not None:
            assert self.gate.wait(10)
        if self.failure is not None:
            raise self.failure
        return self.facts

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.log.close()
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=KEY, fsync=False)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            checkup=self.read,
            checkup_options=self.options,
        )
        self.core.start()
        return self.core

    def run(self, changes: dict[str, Any] | None = None) -> dict[str, Any]:
        """One run, on this thread; the facts are the hardened PC's with ``changes``."""
        self.facts = facts(changes)
        self.machine.advance(60)
        assert self.core.checkups is not None
        self.core.checkups.run("daily")
        latest = self.core.checkups.latest
        assert latest is not None
        return latest

    def records(self, kind: str) -> list[dict[str, Any]]:
        return [r for r in read_records(self.folder / "audit") if r["kind"] == kind]

    def alerts(self) -> list[str]:
        return [r["data"]["rule"] for r in self.records("alert")]

    def client(self) -> LoopbackClient:
        return LoopbackClient(self.core.handle, USER)

    def close(self) -> None:
        if self.gate is not None:
            self.gate.set()
        if self.core.checkups is not None:
            self.core.checkups.wait(10)
        if self.log is not None:
            self.log.close()


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    made.close()


# ---------------------------------------------------------------------- what is a drop


def test_only_a_drop_in_a_rated_status_counts() -> None:
    before = rated(run_checks(facts()))
    found, _ = drops(before, run_checks(facts(FIREWALL_OFF)))
    assert [(d.check, d.before, d.after) for d in found] == [
        ("firewall", Status.OK, Status.AT_RISK)
    ]
    better, _ = drops(rated(run_checks(facts(FIREWALL_OFF))), run_checks(facts()))
    assert better == []


def test_the_first_run_is_a_baseline() -> None:
    assert drops(None, run_checks(facts(FIREWALL_OFF))) == ([], {})


def test_an_unread_check_keeps_its_last_rated_status() -> None:
    known = rated(run_checks(facts()))
    unread_results = run_checks(facts({reg(c.REG_SCRIPT_BLOCK): Unreadable(Reason.FAILED, "x")}))
    unread = rated(unread_results)
    assert unread["script-block-logging"] == Status.UNKNOWN.value
    assert drops(known, unread_results)[0] == []
    merged = carry(known, unread)
    assert merged["script-block-logging"] == Status.OK.value
    found, _ = drops(merged, run_checks(facts(SCRIPT_BLOCK_OFF)))
    assert [d.check for d in found] == ["script-block-logging"]
    assert carry({}, {"x": "not a status"}) == {}


def test_checks_that_only_go_out_of_date_never_alert() -> None:
    known = rated(run_checks(facts()))
    stale = run_checks(facts({"update": {"days": 400}}))
    found, skipped = drops(known, stale)
    assert found == []
    assert set(skipped) == {"windows-update"} <= AGEING


def test_a_drop_becomes_an_admin_event_the_rules_read() -> None:
    (drop,) = drops(rated(run_checks(facts())), run_checks(facts(FIREWALL_OFF)))[0]
    event = drop_event(drop, T0)
    assert event.event.action == "windows.protection.weakened"
    assert event.extra["check"] == "firewall"
    assert event.extra["risk"] == "high"


# ---------------------------------------------------------------------- in the service


def test_without_a_reader_there_is_no_checkup(tmp_path: Path) -> None:
    machine = FakeOS(start=T0)
    with AuditLog(tmp_path, clock=machine.now, keys=KEY, fsync=False) as log:
        core = ServiceCore(machine, log, builtin())
        assert core.checkups is None
        assert core.status()["checkup"] is None
        answer = LoopbackClient(core.handle, USER).send("checkup")
        assert not answer.ok
        assert "does not run the checkup" in answer.message
        core.stop_checkups(0)  # nothing to stop


def test_the_first_run_records_a_baseline_and_alerts_nothing(rig: Rig) -> None:
    latest = rig.run(FIREWALL_OFF)
    (record,) = rig.records("checkup")
    assert record["data"]["statuses"]["firewall"] == Status.AT_RISK.value
    assert record["data"]["alerted"] == []
    assert record["data"]["audit"]["ok"] is True
    assert rig.alerts() == []
    assert latest["elevated"] is True
    assert "firewall" in latest["attention"]


def test_a_protection_switched_off_alerts_by_its_risk(rig: Rig) -> None:
    rig.run()
    rig.run({**FIREWALL_OFF, **SCRIPT_BLOCK_OFF})
    assert sorted(rig.alerts()) == ["PRH-WIN-008", "PRH-WIN-009"]
    record = rig.records("checkup")[-1]
    assert {a["check"] for a in record["data"]["alerted"]} == {"firewall", "script-block-logging"}
    rig.run({**FIREWALL_OFF, **SCRIPT_BLOCK_OFF})  # still off: no second alert
    assert len(rig.alerts()) == 2


def test_the_default_policy_never_acts_on_these_alerts(rig: Rig) -> None:
    rig.run()
    rig.run(FIREWALL_OFF)
    (record,) = rig.records("decision")
    assert record["data"]["actions"] == []
    assert record["data"]["outcome"] == "nothing"


def test_a_drop_while_prohori_was_stopped_shows_after_the_restart(rig: Rig) -> None:
    rig.run()
    rig.start()  # the earlier run is read back from the audit log
    rig.run(FIREWALL_OFF)
    assert rig.alerts() == ["PRH-WIN-008"]


def test_changes_made_by_checkup_fix_do_not_alert(rig: Rig) -> None:
    rig.run()
    with rig.core.lock:
        rig.core._record_hardening(
            {"phase": "undo_intent", "action": "a1", "fix": "script-block-logging"}
        )
    rig.start()  # the fix is read back too
    rig.run(SCRIPT_BLOCK_OFF)
    assert rig.alerts() == []
    record = rig.records("checkup")[-1]
    assert record["data"]["skipped"] == {"script-block-logging": "changed by prohori checkup fix"}
    rig.run()
    rig.run(SCRIPT_BLOCK_OFF)  # not changed by Prohori this time
    assert rig.alerts() == ["PRH-WIN-009"]


def test_defenders_own_event_is_not_alerted_twice(rig: Rig) -> None:
    rig.run()
    xml = event_xml(
        provider="Microsoft-Windows-Windows Defender",
        event_id=5001,
        channel="Microsoft-Windows-Windows Defender/Operational",
        record_id=9,
        time=rig.machine.now(),
        data={"Product Version": "4.18.1"},
    )
    event = WindowsSecurityParser().parse_rendered(xml, "defender:9")
    assert event is not None
    rig.core.feed([event])
    assert rig.alerts() == ["PRH-WIN-007"]
    rig.run({"defender.status": REALTIME_OFF_STATUS})
    assert rig.alerts() == ["PRH-WIN-007"]
    skipped = rig.records("checkup")[-1]["data"]["skipped"]
    assert skipped == {"defender-realtime": "already alerted from Defender's own event"}


def test_a_failed_read_is_recorded_and_changes_nothing(rig: Rig) -> None:
    rig.run()
    rig.failure = OSError("PowerShell did not answer")
    latest = rig.run(FIREWALL_OFF)
    assert latest["error"] == "OSError: PowerShell did not answer"
    assert "statuses" not in rig.records("checkup")[-1]["data"]
    rig.failure = None
    rig.run(FIREWALL_OFF)
    assert rig.alerts() == ["PRH-WIN-008"]  # compared with the run before the failure


def test_a_changed_audit_record_is_alerted_once(rig: Rig) -> None:
    rig.run()
    current = rig.folder / "audit" / CURRENT
    lines = current.read_bytes().splitlines(keepends=True)
    lines[1] = lines[1].replace(b'"phase"', b'"Phase"')  # the start heartbeat, edited
    current.write_bytes(b"".join(lines))
    latest = rig.run()
    assert latest["audit"]["ok"] is False
    assert latest["audit"]["seq"] == 3  # the record after the edited one no longer follows
    assert rig.alerts() == ["PRH-WIN-010"]
    rig.run()
    rig.start()
    rig.run()
    assert rig.alerts() == ["PRH-WIN-010"]  # the same break, not alerted again


def test_an_audit_check_that_fails_to_run_is_not_a_finding(rig: Rig) -> None:
    rig.core.checkups.verify_audit = _raise  # type: ignore[union-attr]
    assert rig.run()["audit"] == {"ok": None}
    assert rig.alerts() == []


def _raise() -> Any:
    msg = "folder gone"
    raise OSError(msg)


# ---------------------------------------------------------------------- when it runs


def test_it_runs_after_the_start_and_then_daily(tmp_path: Path) -> None:
    rig = Rig(tmp_path, first_delay=timedelta(minutes=2))
    try:
        runs = rig.core.checkups
        assert runs is not None
        rig.core.tick()
        assert runs.running is None  # too soon after the start
        rig.machine.advance(120)
        rig.core.tick()
        runs.wait(10)
        assert [r["data"]["trigger"] for r in rig.records("checkup")] == ["start"]
        assert runs.due(rig.machine.now()) is None
        rig.machine.advance(24 * 3600)
        assert runs.due(rig.machine.now()) == "daily"
        status = rig.core.status()["checkup"]
        assert status["attention"] == 0
        assert status["audit_ok"] is True
        assert status["last_run"] is not None
    finally:
        rig.close()


def test_a_run_reads_without_the_lock_and_asked_runs_are_spaced(rig: Rig) -> None:
    rig.gate = threading.Event()
    answer = rig.client().send("checkup_run")
    assert answer.ok, answer.message
    assert rig.reading.wait(10)
    assert rig.client().send("status").ok  # the core answers while the run reads
    busy = rig.client().send("checkup_run")
    assert not busy.ok
    assert "running" in busy.message
    shown = rig.client().send("checkup").result
    assert shown["running"] == "request"
    rig.gate.set()
    assert rig.core.checkups is not None
    rig.core.checkups.wait(10)
    soon = rig.client().send("checkup_run")
    assert not soon.ok
    assert "less than 30 s ago" in soon.message
    shown = rig.client().send("checkup").result
    assert shown["latest"]["trigger"] == "request"
    assert len(shown["latest"]["results"]) == len(c.CHECKS)


def test_a_run_still_reading_at_stop_records_nothing(rig: Rig) -> None:
    rig.gate = threading.Event()
    assert rig.core.checkups is not None
    rig.core.checkups.start("request")
    assert rig.reading.wait(10)
    rig.core.stop_checkups(0)
    rig.gate.set()
    rig.core.checkups.wait(10)
    assert rig.records("checkup") == []
    rig.core.checkups.start("request")  # nothing starts once stopping
    assert rig.core.checkups.running is None
    assert rig.core.checkups.due(rig.machine.now()) is None


# ---------------------------------------------------------------------- after a fix

UNDO = {"phase": "undo_intent", "action": "a1"}


def test_a_fix_is_followed_by_a_look_of_its_own(rig: Rig) -> None:
    runs = rig.core.checkups
    assert runs is not None
    rig.run()
    assert rig.core.status()["checkup"]["running"] is None
    rig.core._look_again()
    assert (
        rig.client().send("checkup").result["running"] == "fix"
    )  # nobody takes the old one for new
    rig.core.tick()
    runs.wait(10)
    assert rig.records("checkup")[-1]["data"]["trigger"] == "fix"
    assert rig.client().send("checkup").result["running"] is None
    assert runs.due(rig.machine.now()) is None


def test_a_fix_while_a_look_goes_on_is_followed_by_another(rig: Rig) -> None:
    runs = rig.core.checkups
    assert runs is not None
    rig.run()
    rig.gate = threading.Event()
    rig.reading.clear()
    runs.start("request")
    assert rig.reading.wait(10)
    with rig.core.lock:  # the protection is on for this look, and off for the next one
        rig.core._record_hardening({**UNDO, "fix": "script-block-logging"})
    rig.core._look_again()
    rig.gate.set()
    runs.wait(10)
    assert runs.due(rig.machine.now()) == "fix"
    rig.run(SCRIPT_BLOCK_OFF)
    assert rig.alerts() == []  # what somebody asked for is no attack
    assert runs.due(rig.machine.now()) is None


@pytest.mark.parametrize("restarted", [False, True])
def test_an_undo_that_shows_after_a_restart_of_the_pc_is_no_attack(
    rig: Rig, restarted: bool
) -> None:
    rig.run()
    with rig.core.lock:
        rig.core._record_hardening({**UNDO, "fix": "smb1"})
    rig.run()  # nothing to be seen yet
    if restarted:
        rig.start()
    there = {"feature.SMB1Protocol": "Enabled"}
    assert rig.run(there)["skipped"] == {"smb1": "changed by prohori checkup fix"}
    assert rig.alerts() == []
    if restarted:
        rig.start()
    rig.run()
    rig.run(there)  # and that was all it excuses
    assert len(rig.alerts()) == 1


def test_a_fix_made_again_excuses_nothing_later(rig: Rig) -> None:
    rig.run()
    with rig.core.lock:
        rig.core._record_hardening({**UNDO, "fix": "smb1"})
        rig.core._record_hardening({"phase": "intent", "action": "a2", "fix": "smb1"})
    rig.run()
    rig.run({"feature.SMB1Protocol": "Enabled"})
    assert len(rig.alerts()) == 1
