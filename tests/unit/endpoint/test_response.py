# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The response engine on FakeOS: every action and its undo, the safety checks, TTL expiry,
the undo journal across restarts and the self-limit (R5)."""

import dataclasses
import tempfile
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from prohori.endpoint.audit import CURRENT, AuditLog, MemoryKeyStore, read_records, verify
from prohori.endpoint.os import FIREWALL_GROUP, FakeOS, NotPermittedError, Priority, ProcessEntry
from prohori.endpoint.pipeline import Response
from prohori.endpoint.policy import Action, Policy, decide, parse_policy
from prohori.endpoint.response import (
    BREAKER_RULE,
    CONTAINMENT,
    NOT_LOOPBACK,
    PLANS,
    ResponseEngine,
    State,
    Status,
    load_journal,
)
from prohori.endpoint.response import engine as engine_module
from prohori.endpoint.response.engine import PROPOSAL_LIFE
from prohori.schema import Alert, Severity

KEY = MemoryKeyStore(b"r" * 32)
EXE = "C:\\Users\\me\\Downloads\\invoice.exe"
RUN_VALUE = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"
STARTUP_ITEM = (
    "C:\\Users\\me\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\x.lnk"
)
DOCUMENT = "C:\\Users\\me\\Documents\\report.docx"


def _policy(do: list[str], *, mode: str = "enforce", ttl: str = "15m") -> Policy:
    policy, errors = parse_policy(
        {
            "version": 1,
            "mode": mode,
            "playbooks": [
                {"id": "all", "when": {"rule": "*"}, "do": do, "mode": mode, "ttl": ttl},
            ],
        }
    )
    assert errors == [], errors
    assert policy is not None
    return policy


class Bench:
    """A FakeOS machine, an audit log and an engine, reopened like a service restart."""

    def __init__(self, directory: Path, policy: Policy, **options: object) -> None:
        self.directory = directory
        self.machine = FakeOS()
        self.policy = policy
        self.options = options
        self.app = self.machine.start_process(EXE)
        self.machine.advance(1)
        self.log = self._log()
        self.engine = ResponseEngine(self.machine, self.log, policy, **options)  # type: ignore[arg-type]

    def _log(self) -> AuditLog:
        return AuditLog(self.directory, clock=self.machine.now, keys=KEY, fsync=False)

    def restart(self) -> ResponseEngine:
        self.log.close()
        self.log = self._log()
        self.engine = ResponseEngine(self.machine, self.log, self.policy, **self.options)  # type: ignore[arg-type]
        return self.engine

    def alert(self, entities: dict[str, str] | None = None, rule: str = "PRH-TEST-001") -> Alert:
        now = self.machine.now()
        default = {"process.pid": str(self.app.pid), "process.executable": EXE}
        return Alert(
            detector_id=rule,
            title="test",
            severity=Severity.HIGH,
            event_ids=("evt-1",),
            entities=default if entities is None else entities,
            first_seen=now,
            last_seen=now,
        )

    def respond(self, alert: Alert | None = None) -> list[Status]:
        alert = alert or self.alert()
        handled = self.engine.handle(Response(alert, decide(alert, self.policy)))
        return [r.status for r in handled.results]

    def entry(self) -> ProcessEntry:
        found = self.machine.process(self.app.pid)
        assert found is not None
        return found

    def close(self) -> None:
        self.log.close()


Make = Callable[..., Bench]


@pytest.fixture
def bench(tmp_path: Path) -> Iterator[Make]:
    made: list[Bench] = []

    def make(do: list[str], **kwargs: object) -> Bench:
        mode = str(kwargs.pop("mode", "enforce"))
        ttl = str(kwargs.pop("ttl", "15m"))
        made.append(
            Bench(tmp_path / f"audit{len(made)}", _policy(do, mode=mode, ttl=ttl), **kwargs)
        )
        return made[-1]

    yield make
    for item in made:
        item.close()


def test_every_policy_action_has_a_plan() -> None:
    assert set(PLANS) == set(Action)


# ---------------------------------------------------------------------- processes


def test_suspend_is_journaled_and_undone(bench: Make) -> None:
    b = bench(["suspend_process"])
    assert b.respond() == [Status.DONE]
    assert b.entry().suspended
    record = b.engine.in_effect()[0]
    assert record.state is State.ACTIVE
    assert record.expires is None  # suspension stays until undone
    result = b.engine.undo(record.id)
    assert result.ok
    assert not b.entry().suspended
    assert b.engine.in_effect() == []
    assert verify(b.directory, key=KEY.get()).ok
    replayed = load_journal(b.directory).actions[record.id]
    assert replayed.state is State.UNDONE


def test_the_journal_is_written_before_the_action(bench: Make) -> None:
    b = bench(["suspend_process"])
    seen: list[str] = []
    original = b.machine.suspend_process

    def spy(ref):  # type: ignore[no-untyped-def]
        seen.extend(load_journal(b.directory).actions)
        original(ref)

    b.machine.suspend_process = spy  # type: ignore[method-assign]
    b.respond()
    assert len(seen) == 1  # the intent was on disk when the process was suspended


def test_a_reused_pid_is_never_touched(bench: Make) -> None:
    b = bench(["suspend_process"])
    alert = b.alert()
    b.machine.end_process(b.app.pid)
    b.machine.advance(5)
    other = b.machine.start_process("C:\\Program Files\\Editor\\editor.exe")
    assert other.pid == b.app.pid  # Windows handed the id on
    before = len(b.machine.actions())
    statuses = [r.status for r in b.engine.handle(Response(alert, decide(alert, b.policy))).results]
    assert statuses == [Status.REFUSED]
    assert b.machine.actions()[before:] == []
    assert "reused" in (b.engine.actions[next(iter(b.engine.actions))].error or "")


def test_a_reused_pid_of_the_same_program_is_refused(bench: Make) -> None:
    b = bench(["suspend_process"])
    alert = b.alert()
    b.machine.end_process(b.app.pid)
    b.machine.advance(5)
    again = b.machine.start_process(EXE)  # the same program started again, with the same pid
    assert again.pid == b.app.pid
    statuses = [r.status for r in b.engine.handle(Response(alert, decide(alert, b.policy))).results]
    assert statuses == [Status.REFUSED]
    assert not b.entry().suspended


def test_a_start_time_rounded_by_the_source_is_accepted(bench: Make) -> None:
    b = bench(["suspend_process"])
    started = b.entry().ref.started.replace(microsecond=654_321)
    b.machine._processes[b.app.pid] = b.entry().__class__(
        ref=type(b.entry().ref)(b.app.pid, started), name="invoice.exe", executable=EXE
    )
    rounded = started.replace(microsecond=654_000)  # Sysmon logs milliseconds
    alert = b.alert().model_copy(update={"first_seen": rounded, "last_seen": rounded})
    assert b.respond(alert) == [Status.DONE]


def test_a_pid_now_running_another_program_is_refused(bench: Make) -> None:
    b = bench(["suspend_process"])
    alert = b.alert({"process.pid": str(b.app.pid), "process.executable": "C:\\x\\other.exe"})
    assert b.respond(alert) == [Status.REFUSED]
    assert not b.entry().suspended


def test_a_pid_alone_is_not_enough(bench: Make) -> None:
    b = bench(["suspend_process"])
    assert b.respond(b.alert({"process.pid": str(b.app.pid)})) == [Status.REFUSED]
    assert not b.entry().suspended


def test_the_never_touch_list_is_checked_on_the_live_process(bench: Make) -> None:
    b = bench(["suspend_process", "kill_process", "lower_priority"])
    harmless = b.alert()
    decision = decide(harmless, b.policy)  # says enforce, for another process
    for pid, name in ((712, "lsass.exe"), (936, "MsMpEng.exe"), (4312, "explorer.exe")):
        lying = b.alert({"process.pid": str(pid), "process.name": name})
        before = len(b.machine.actions())
        handled = b.engine.handle(Response(lying, decision))
        assert {r.status for r in handled.results} == {Status.REFUSED}
        assert b.machine.actions()[before:] == []


def test_own_processes_are_never_touched(bench: Make) -> None:
    b = bench(["suspend_process"], own_pids=frozenset())
    b.engine.context = type(b.engine.context)(b.machine, b.policy, own_pids=frozenset({b.app.pid}))
    assert b.respond() == [Status.REFUSED]


def test_kill_is_permanent(bench: Make) -> None:
    b = bench(["kill_process"])
    assert b.respond() == [Status.DONE]
    assert b.machine.process(b.app.pid) is None
    record = next(iter(b.engine.actions.values()))
    assert record.state is State.PERMANENT
    assert b.engine.in_effect() == []
    assert b.engine.undo(record.id).detail.endswith("permanent")


def test_lower_priority_expires(bench: Make) -> None:
    b = bench(["lower_priority"], ttl="10m")
    b.respond()
    assert b.entry().priority is Priority.IDLE
    b.machine.advance(599)
    assert b.engine.expire() == []
    b.machine.advance(1)
    assert [r.ok for r in b.engine.expire()] == [True]
    assert b.entry().priority is Priority.NORMAL


def test_undo_after_the_process_ended_changes_nothing(bench: Make) -> None:
    b = bench(["suspend_process"])
    b.respond()
    b.machine.end_process(b.app.pid)
    result = b.engine.undo(b.engine.in_effect()[0].id)
    assert result.ok
    assert "ended" in result.detail


# ---------------------------------------------------------------------- network


def test_process_network_block_and_its_expiry(bench: Make) -> None:
    b = bench(["block_process_network"], ttl="30m")
    b.respond()
    rules = b.machine.firewall_rules()
    assert [r.direction.value for r in rules] == ["inbound", "outbound"]
    assert {r.program for r in rules} == {EXE}
    assert {r.group for r in rules} == {FIREWALL_GROUP}
    assert {r.expires for r in rules} == {b.machine.now() + timedelta(minutes=30)}
    b.machine.advance(30 * 60)
    b.engine.expire()
    assert b.machine.firewall_rules() == []


def test_a_program_path_without_pid_can_be_blocked(bench: Make) -> None:
    b = bench(["block_process_network"])
    assert b.respond(b.alert({"process.executable": EXE})) == [Status.DONE]
    windows = b.alert({"process.executable": "C:\\Windows\\System32\\svchost.exe"})
    decision = decide(b.alert({"process.executable": EXE}), b.policy)
    handled = b.engine.handle(Response(windows, decision))
    assert [r.status for r in handled.results] == [Status.REFUSED]


def test_address_block(bench: Make) -> None:
    b = bench(["block_address"])
    assert b.respond(b.alert({"destination.ip": "203.0.113.9"})) == [Status.DONE]
    assert {r.remote_address for r in b.machine.firewall_rules()} == {"203.0.113.9"}
    for bad in ("127.0.0.1", "::1", "0.0.0.0", "not-an-ip"):  # noqa: S104 - a test value
        assert b.respond(b.alert({"destination.ip": bad})) == [Status.REFUSED]


def test_isolation_keeps_loopback_and_ends_by_itself(bench: Make) -> None:
    b = bench(["isolate_host"])
    b.respond(b.alert({"destination.ip": "203.0.113.9"}))
    rules = b.machine.firewall_rules()
    assert {r.remote_address for r in rules} == {NOT_LOOPBACK}
    assert "127.0.0.1" not in NOT_LOOPBACK
    assert "::1," not in NOT_LOOPBACK
    b.machine.advance(15 * 60)
    b.engine.expire()
    assert b.machine.firewall_rules() == []


def test_a_failed_action_is_cleaned_up(bench: Make) -> None:
    b = bench(["block_address"])
    original = b.machine.add_firewall_rule
    calls: list[object] = []

    def flaky(rule):  # type: ignore[no-untyped-def]
        calls.append(rule)
        if len(calls) == 2:
            msg = "the firewall service is not running"
            raise NotPermittedError(msg)
        original(rule)

    b.machine.add_firewall_rule = flaky  # type: ignore[method-assign]
    assert b.respond(b.alert({"destination.ip": "203.0.113.9"})) == [Status.FAILED]
    assert b.machine.firewall_rules() == []  # the first rule was removed again
    assert next(iter(b.engine.actions.values())).state is State.FAILED
    assert next(iter(b.restart().actions.values())).state is State.FAILED


# ---------------------------------------------------------------------- files


def _file(b: Bench, path: str = DOCUMENT) -> str:
    b.machine.write_file(path, by=b.app.pid, data=b"secret plans\x00\xff")
    b.machine.take_events()
    return path


def test_quarantine_and_byte_identical_restore(bench: Make) -> None:
    b = bench(["quarantine_file"])
    path = _file(b)
    digest = b.machine.file_sha256(path)
    assert b.respond(b.alert({"file.path": path})) == [Status.DONE]
    record = b.engine.in_effect()[0]
    assert not b.machine.file_exists(path)
    stored = b.machine.file(record.undo["quarantined"])  # type: ignore[index]
    assert stored is not None
    assert stored.execute_denied
    note = b.machine.file(f"C:\\ProgramData\\Prohori\\quarantine\\{record.id}\\record.json")
    assert note is not None
    assert path.encode().replace(b"\\", b"\\\\") in note.data
    assert b.engine.undo(record.id).ok
    restored = b.machine.file(path)
    assert restored is not None
    assert restored.sha256 == digest
    assert not restored.execute_denied


def test_restore_never_overwrites(bench: Make) -> None:
    b = bench(["quarantine_file"])
    path = _file(b)
    b.respond(b.alert({"file.path": path}))
    record = b.engine.in_effect()[0]
    b.machine.write_file(path, by=b.app.pid, data=b"a new file")
    result = b.engine.undo(record.id)
    assert not result.ok
    assert "exists again" in result.detail
    assert b.engine.actions[record.id].state is State.ACTIVE
    restarted = b.restart().actions[record.id]
    assert restarted.state is State.ACTIVE
    assert restarted.error is not None


def test_quarantine_with_linux_paths(bench: Make) -> None:
    b = bench(["quarantine_file"])
    b.engine.context = dataclasses.replace(
        b.engine.context, quarantine_dir="/var/lib/prohori/quarantine"
    )
    path = _file(b, "/home/me/Downloads/tool")
    assert b.respond(b.alert({"file.path": path})) == [Status.DONE]
    record = b.engine.in_effect()[0]
    assert record.undo is not None
    folder = f"/var/lib/prohori/quarantine/{record.id}"
    assert record.undo["quarantined"] == f"{folder}/tool.quarantine"
    assert b.machine.file(f"{folder}/record.json") is not None
    b.machine.make_link("/home/me/Downloads")
    assert not b.engine.undo(record.id).ok
    for refused in ("/usr/bin/tool", "/home/me/.ssh/id_ed25519"):
        _file(b, refused)
        assert b.respond(b.alert({"file.path": refused})) == [Status.REFUSED]


@pytest.mark.parametrize(
    ("path", "status"),
    [
        ("/home/me/.config/autostart/odd.desktop", Status.DONE),
        ("/home/me/.config/systemd/user/odd.service", Status.DONE),
        ("/etc/systemd/system/odd.service", Status.DONE),
        ("/home/me/notes.txt", Status.REFUSED),
    ],
)
def test_what_starts_by_itself_on_linux(bench: Make, path: str, status: Status) -> None:
    b = bench(["disable_persistence"])
    _file(b, path)
    assert b.respond(b.alert({"file.path": path})) == [status]


def test_a_file_is_not_put_back_through_a_link(bench: Make) -> None:
    b = bench(["quarantine_file"])
    path = _file(b)
    b.respond(b.alert({"file.path": path}))
    record = b.engine.in_effect()[0]
    b.machine.make_link(path.rsplit("\\", 1)[0])
    result = b.engine.undo(record.id)
    assert not result.ok
    assert "is a link now" in result.detail
    assert not b.machine.file_exists(path)
    stored = b.machine.file(record.undo["quarantined"])  # type: ignore[index]
    assert stored is not None
    assert stored.execute_denied  # it still cannot be run
    assert b.engine.actions[record.id].state is State.ACTIVE


def test_a_file_behind_a_link_is_not_quarantined(bench: Make) -> None:
    b = bench(["quarantine_file"])
    path = _file(b)
    b.machine.make_link(path.rsplit("\\", 2)[0])  # a folder further up counts too
    assert b.respond(b.alert({"file.path": path})) == [Status.REFUSED]
    assert b.machine.file_exists(path)


def test_a_link_made_at_the_last_moment_stops_the_move(bench: Make) -> None:
    b = bench(["quarantine_file"])
    path = _file(b)
    folder = path.rsplit("\\", 1)[0]
    write = b.machine.write_text

    def swap(path: str, text: str) -> None:
        write(path, text)
        b.machine.make_link(folder)

    b.machine.write_text = swap  # type: ignore[method-assign]
    assert b.respond(b.alert({"file.path": path})) == [Status.FAILED]
    assert not [c for c in b.machine.calls if c.name == "move_file"]


def test_a_file_changed_in_quarantine_stays_there(bench: Make) -> None:
    b = bench(["quarantine_file"])
    path = _file(b)
    b.respond(b.alert({"file.path": path}))
    record = b.engine.in_effect()[0]
    b.machine.write_file(record.undo["quarantined"], by=b.app.pid, data=b"tampered")  # type: ignore[index]
    assert not b.engine.undo(record.id).ok
    assert not b.machine.file_exists(path)


@pytest.mark.parametrize(
    "path",
    [
        "C:\\Windows\\System32\\drivers\\etc\\hosts",
        "C:\\Program Files\\App\\app.dll",
        "C:\\ProgramData\\Prohori\\policy.yml",
        "C:\\Users\\me\\.ssh\\id_ed25519",
        "C:\\Users\\me\\code\\site\\.git\\config",
    ],
)
def test_protected_folders_are_never_quarantined(bench: Make, path: str) -> None:
    b = bench(["quarantine_file"])
    _file(b, path)
    before = len(b.machine.actions())
    assert b.respond(b.alert({"file.path": path})) == [Status.REFUSED]
    assert b.machine.actions()[before:] == []


def test_run_entry_disabled_and_restored(bench: Make) -> None:
    b = bench(["disable_persistence"])
    b.machine.set_registry(RUN_VALUE, f'"{EXE}" --quiet', by=b.app.pid)
    assert b.respond(b.alert({"registry.path": RUN_VALUE})) == [Status.DONE]
    assert b.machine.registry_read(RUN_VALUE) is None
    record = b.engine.in_effect()[0]
    assert b.machine.file(f"C:\\ProgramData\\Prohori\\snapshots\\{record.id}\\run-key.reg.txt")
    assert b.engine.undo(record.id).ok
    assert b.machine.registry_read(RUN_VALUE) == f'"{EXE}" --quiet'


def test_a_run_entry_set_again_is_left_alone(bench: Make) -> None:
    b = bench(["disable_persistence"])
    b.machine.set_registry(RUN_VALUE, "old", by=b.app.pid)
    b.respond(b.alert({"registry.path": RUN_VALUE}))
    b.machine.set_registry(RUN_VALUE, "new", by=b.app.pid)
    assert not b.engine.undo(b.engine.in_effect()[0].id).ok
    assert b.machine.registry_read(RUN_VALUE) == "new"


def test_startup_items_are_quarantined_and_others_refused(bench: Make) -> None:
    b = bench(["disable_persistence"])
    _file(b, STARTUP_ITEM)
    assert b.respond(b.alert({"file.path": STARTUP_ITEM})) == [Status.DONE]
    assert not b.machine.file_exists(STARTUP_ITEM)
    _file(b)
    assert b.respond(b.alert({"file.path": DOCUMENT})) == [Status.REFUSED]
    other_key = "HKCU\\Software\\Vendor\\Setting"
    assert b.respond(b.alert({"registry.path": other_key})) == [Status.REFUSED]


def test_snapshot_copies_and_is_permanent(bench: Make) -> None:
    b = bench(["snapshot_targets"])
    b.machine.write_file(EXE, by=4312, data=b"MZ fake")
    b.machine.set_registry(RUN_VALUE, "x", by=b.app.pid)
    alert = b.alert(
        {"process.pid": str(b.app.pid), "process.executable": EXE, "registry.path": RUN_VALUE}
    )
    assert b.respond(alert) == [Status.DONE]
    record = next(iter(b.engine.actions.values()))
    assert record.state is State.PERMANENT
    folder = f"C:\\ProgramData\\Prohori\\snapshots\\{record.id}"
    copy = b.machine.file(f"{folder}\\01-invoice.exe")
    assert copy is not None
    assert copy.data == b"MZ fake"
    assert b.machine.file(f"{folder}\\registry-01.reg.txt") is not None
    assert b.machine.file(f"{folder}\\manifest.json") is not None
    assert b.machine.file_exists(EXE)  # nothing moved


def test_lock_screen(bench: Make) -> None:
    b = bench(["lock_screen"])
    assert b.respond() == [Status.DONE]
    assert b.machine.locked


# ---------------------------------------------------------------------- modes and the breaker


def test_ask_proposes_and_acts_only_when_approved(bench: Make) -> None:
    b = bench(["suspend_process"], mode="ask")
    before = len(b.machine.actions())
    assert b.respond() == [Status.PROPOSED]
    assert b.machine.actions()[before:] == []
    proposal = next(iter(b.engine.proposals))
    result = b.engine.approve(proposal)
    assert result.status is Status.DONE
    assert b.entry().suspended
    assert b.engine.actions[result.id].approved


def test_a_question_is_asked_once_and_not_for_ever(bench: Make) -> None:
    b = bench(["suspend_process"], mode="ask")
    b.respond()
    b.respond()
    (proposal,) = b.engine.proposals.values()
    assert proposal.id.startswith("prop-")
    b.machine.advance(PROPOSAL_LIFE.total_seconds() - 1)
    assert b.engine.expire() == []
    assert b.engine.proposals
    b.machine.advance(2)
    b.engine.expire()
    assert b.engine.proposals == {}
    phases = [r["data"]["phase"] for r in read_records(b.log.directory) if r["kind"] == "proposal"]
    assert phases == ["asked", "expired"]


def test_a_question_is_about_the_newest_process_with_that_number(bench: Make) -> None:
    b = bench(["suspend_process"], mode="ask")
    b.respond()
    b.machine.advance(60)
    newer = b.alert()
    b.respond(newer)
    (proposal,) = b.engine.proposals.values()
    assert proposal.alert is newer


def test_the_oldest_question_goes_when_there_are_too_many(
    bench: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engine_module, "MAX_PROPOSALS", 2)
    b = bench(["block_address"], mode="ask")
    for last in (1, 2, 3):
        b.respond(b.alert({"destination.ip": f"203.0.113.{last}"}))
    assert [p.alert.entities["destination.ip"] for p in b.engine.proposals.values()] == [
        "203.0.113.2",
        "203.0.113.3",
    ]


def test_observe_does_nothing(bench: Make) -> None:
    b = bench(["suspend_process", "isolate_host"], mode="observe")
    before = len(b.machine.actions())
    assert b.respond() == []
    assert b.machine.actions()[before:] == []
    assert b.engine.actions == {}


def test_the_breaker_trips_raises_an_alert_and_survives_a_restart(bench: Make) -> None:
    b = bench(["block_address"], breaker_limit=3)
    raised: list[Alert] = []
    statuses: list[Status] = []
    for n in range(5):
        alert = b.alert({"destination.ip": f"203.0.113.{n + 1}"})
        handled = b.engine.handle(Response(alert, decide(alert, b.policy)))
        statuses += [r.status for r in handled.results]
        raised += handled.raised
    assert statuses == [Status.DONE] * 3 + [Status.PROPOSED] * 2
    assert [a.detector_id for a in raised] == [BREAKER_RULE]
    assert len(b.machine.firewall_rules()) == 6
    engine = b.restart()
    assert engine.breaker.tripped
    assert b.respond(b.alert({"destination.ip": "203.0.113.50"})) == [Status.PROPOSED]
    engine.reset_breaker()
    assert b.respond(b.alert({"destination.ip": "203.0.113.51"})) == [Status.DONE]
    assert not b.restart().breaker.tripped


def test_the_breaker_window_slides(bench: Make) -> None:
    b = bench(["block_address"], breaker_limit=2)
    for n in range(6):
        assert b.respond(b.alert({"destination.ip": f"203.0.113.{n + 1}"})) == [Status.DONE]
        b.machine.advance(31)
    assert not b.engine.breaker.tripped


# ---------------------------------------------------------------------- journal and restarts


def test_an_action_cut_short_is_undone_at_the_next_start(bench: Make) -> None:
    b = bench(["suspend_process"])
    original = b.machine.suspend_process

    def crash(ref):  # type: ignore[no-untyped-def]
        original(ref)
        raise KeyboardInterrupt  # the process dies before the outcome is written

    b.machine.suspend_process = crash  # type: ignore[method-assign]
    with pytest.raises(KeyboardInterrupt):
        b.respond()
    b.machine.suspend_process = original  # type: ignore[method-assign]
    assert b.entry().suspended
    engine = b.restart()
    pending = [r for r in engine.actions.values() if r.state is State.PENDING]
    assert len(pending) == 1
    assert [r.ok for r in engine.recover()] == [True]
    assert not b.entry().suspended
    assert engine.in_effect() == []


def test_timed_actions_expire_after_a_restart(bench: Make) -> None:
    b = bench(["block_address"], ttl="5m")
    b.respond(b.alert({"destination.ip": "203.0.113.9"}))
    b.machine.advance(600)
    engine = b.restart()
    assert len(engine.expire()) == 1
    assert b.machine.firewall_rules() == []


def test_release_all(bench: Make) -> None:
    b = bench(["suspend_process", "block_process_network", "lock_screen"])
    b.respond()
    assert len(b.engine.in_effect()) == 2  # the lock screen has nothing to undo
    results = b.engine.release_all()
    assert all(r.ok for r in results)
    assert not b.entry().suspended
    assert b.machine.firewall_rules() == []
    assert b.restart().in_effect() == []


def test_release_containment_keeps_quarantined_files(bench: Make) -> None:
    b = bench(["suspend_process", "block_process_network", "quarantine_file"])
    path = _file(b)
    b.respond(
        b.alert({"process.pid": str(b.app.pid), "process.executable": EXE, "file.path": path})
    )
    assert {r.action for r in b.engine.in_effect()} == {
        "suspend_process",
        "block_process_network",
        "quarantine_file",
    }
    results = b.engine.release_containment()
    assert sorted(r.record.action for r in results) == ["block_process_network", "suspend_process"]
    assert all(r.ok for r in results)
    assert not b.entry().suspended
    assert b.machine.firewall_rules() == []
    assert [r.action for r in b.engine.in_effect()] == ["quarantine_file"]
    assert not b.machine.file_exists(path)  # still in quarantine
    assert CONTAINMENT.isdisjoint({"quarantine_file", "disable_persistence", "snapshot_targets"})


def test_a_tampered_journal_is_not_acted_on(bench: Make) -> None:
    b = bench(["quarantine_file"])
    path = _file(b)
    b.respond(b.alert({"file.path": path}))
    b.log.close()
    current = b.directory / CURRENT
    current.write_bytes(current.read_bytes().replace(b"report.docx", b"other.docx"))
    b.log = b._log()
    engine = ResponseEngine(b.machine, b.log, b.policy)
    assert engine.journal_problems
    assert engine.actions == {}
    told = [(r.record.id, r.ok) for r in engine.release_all()]
    assert told == [("journal", False)]  # it says that it cannot know what is held
    assert engine.expire() == []


# ---------------------------------------------------------------------- the safety property

PROCESS_ACTIONS = ["suspend_process", "kill_process", "lower_priority", "block_process_network"]
BOOT = [(4, "System"), (712, "lsass.exe"), (936, "MsMpEng.exe"), (820, "svchost.exe")]


@settings(max_examples=40, deadline=None, derandomize=True)
@given(
    global_mode=st.sampled_from(["observe", "ask", "enforce"]),
    book_mode=st.sampled_from(["observe", "ask", "enforce"]),
    actions=st.lists(st.sampled_from(PROCESS_ACTIONS), min_size=1, max_size=4, unique=True),
    target=st.sampled_from([None, *BOOT]),
)
def test_only_enforce_on_a_touchable_process_changes_the_machine(
    global_mode: str, book_mode: str, actions: list[str], target: tuple[int, str] | None
) -> None:
    policy, errors = parse_policy(
        {
            "version": 1,
            "mode": global_mode,
            "playbooks": [{"id": "p", "when": {"rule": "*"}, "do": actions, "mode": book_mode}],
        }
    )
    assert policy is not None, errors
    with tempfile.TemporaryDirectory() as folder:
        b = Bench(Path(folder), policy)
        try:
            entities = (
                {"process.pid": str(b.app.pid), "process.executable": EXE}
                if target is None
                else {"process.pid": str(target[0]), "process.name": target[1]}
            )
            before = len(b.machine.actions())
            alert = b.alert(entities)
            decision = decide(alert, policy)
            b.engine.handle(Response(alert, decision))
            changed = b.machine.actions()[before:]
            acts = target is None and decision.outcome.value == "enforce"
            assert bool(changed) == acts
        finally:
            b.close()
