# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service core and its protocol on FakeOS: framing and limits, permissions, policy
reloads, heartbeats and gaps, and events running through to the response engine."""

import io
import json
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import (
    COMMANDS,
    MAX_REQUEST_BYTES,
    Caller,
    ErrorCode,
    LoopbackClient,
    Request,
    Response,
    ServiceCore,
    serve_one,
)
from prohori.endpoint.service.protocol import HEADER, frame, parse_response

KEY = MemoryKeyStore(b"s" * 32)
USER = Caller(user="S-1-5-21-1-1001", elevated=False, pid=4400)
ADMIN = Caller(user="S-1-5-21-1-1001", elevated=True, pid=4401)
WORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
ENFORCE = """version: 1
mode: enforce
playbooks:
  - id: office-shell
    when: {rule: PRH-PROC-002}
    do: [isolate_host]  # built-in rules name no process yet, so a host-wide action
    mode: enforce
"""


class Rig:
    """A FakeOS machine, an audit folder and a service core, restartable like the service."""

    def __init__(self, folder: Path, policy: str | None = None) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.policy_file = folder / "policy.yml"
        if policy is not None:
            self.policy_file.write_text(policy, encoding="utf-8")
        self.rules = builtin()
        self.log: AuditLog | None = None
        self.core = self.start()

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.log.close()
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=KEY, fsync=False)
        core = ServiceCore(
            self.machine,
            self.log,
            self.rules,
            policy_file=self.policy_file,
            heartbeat_interval=timedelta(minutes=1),
        )
        core.start()
        self.core = core
        return core

    def kill(self) -> None:
        """The process dies: no stop record, the lock goes with it."""
        assert self.log is not None
        self.log.close()
        self.log = None

    def client(self, caller: Caller = USER) -> LoopbackClient:
        return LoopbackClient(self.core.handle, caller)

    def heartbeats(self) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == "heartbeat"]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    if made.log is not None:
        made.log.close()


# ---------------------------------------------------------------------- protocol


def _serve(raw: bytes, core: ServiceCore) -> Response:
    channel = _Bytes(raw)
    serve_one(channel, USER, core.handle)
    return parse_response(channel.sent[HEADER.size :])


class _Bytes:
    def __init__(self, data: bytes) -> None:
        self.incoming = io.BytesIO(data)
        self.sent = b""

    def read(self, size: int) -> bytes:
        return self.incoming.read(size)

    def write(self, data: bytes) -> None:
        self.sent += data


def test_ping_and_status_need_no_elevation(rig: Rig) -> None:
    pong = rig.client().send("ping")
    assert pong.ok
    assert pong.result["protocol"] == 1
    status = rig.client().send("status").result
    assert status["mode"] == "observe"
    assert status["in_effect"] == 0
    assert status["last_gap"] is None


def test_an_oversized_request_is_refused_before_it_is_read(rig: Rig) -> None:
    announced = HEADER.pack(MAX_REQUEST_BYTES + 1)
    answer = _serve(announced + b"x" * 10, rig.core)
    assert answer.error is ErrorCode.TOO_LARGE


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b"not json", ErrorCode.BAD_REQUEST),
        (b"[1, 2]", ErrorCode.BAD_REQUEST),
        (json.dumps({"v": 2, "id": "a", "cmd": "ping"}).encode(), ErrorCode.UNSUPPORTED_VERSION),
        (json.dumps({"v": 1, "id": "bad id!", "cmd": "ping"}).encode(), ErrorCode.BAD_REQUEST),
        (json.dumps({"v": 1, "id": "a", "cmd": "PING"}).encode(), ErrorCode.BAD_REQUEST),
        (
            json.dumps({"v": 1, "id": "a", "cmd": "ping", "args": []}).encode(),
            ErrorCode.BAD_REQUEST,
        ),
        (json.dumps({"v": 1, "id": "a", "cmd": "format_disk"}).encode(), ErrorCode.UNKNOWN_COMMAND),
        (b"\xff\xfe", ErrorCode.BAD_REQUEST),
    ],
)
def test_malformed_requests_get_an_error_answer(rig: Rig, body: bytes, code: ErrorCode) -> None:
    assert _serve(HEADER.pack(len(body)) + body, rig.core).error is code


def test_a_cut_short_request(rig: Rig) -> None:
    assert _serve(HEADER.pack(50) + b"{}", rig.core).error is ErrorCode.BAD_REQUEST
    assert _serve(b"\x00\x00", rig.core).error is ErrorCode.BAD_REQUEST


def test_an_answer_too_large_becomes_an_error(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    from prohori.endpoint.service import transport

    monkeypatch.setattr(transport, "MAX_RESPONSE_BYTES", 40)
    request = frame(Request("a", "status").to_json(), MAX_REQUEST_BYTES)
    assert _serve(request, rig.core).error is ErrorCode.TOO_LARGE


# ---------------------------------------------------------------------- permissions


def test_exactly_the_weakening_commands_need_elevation() -> None:
    elevated = {name for name, (_handler, needs) in COMMANDS.items() if needs}
    assert elevated == {
        "undo",
        "approve",
        "decline",
        "release_all",
        "reset_breaker",
        "reload_policy",
        "policy_level",
        "test_message",
        "startup_disable",
        "stop",
        "checkup_fix",
        "contain",
        "mcp_seal_replace",
    }


@pytest.mark.parametrize(
    "cmd",
    [
        "undo",
        "approve",
        "decline",
        "contain",
        "release_all",
        "reset_breaker",
        "reload_policy",
        "stop",
        "mcp_seal_replace",
    ],
)
def test_an_unelevated_caller_cannot_weaken_protection(rig: Rig, cmd: str) -> None:
    answer = rig.client(USER).send(cmd, id="act-1")
    assert answer.error is ErrorCode.NOT_PERMITTED
    assert "administrator" in answer.message
    assert not rig.core.stop_requested


def test_elevated_requests_are_recorded_with_the_user(rig: Rig) -> None:
    assert rig.client(ADMIN).send("stop").ok
    assert rig.core.stop_requested
    notes = [r["data"] for r in read_records(rig.folder / "audit") if r["kind"] == "note"]
    assert {"event": "request", "cmd": "stop", "user": ADMIN.user} in notes


def _agent_record(**changes: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "session": "s1",
        "tool": "Bash",
        "verdict": "allow",
        "checks": [],
        "programs": ["git"],
        "command_sha256": "a" * 64,
        "cwd": "C:\\proj",
        "snapshot": "20261212T090000Z-abcdef",
        "items": [],
        "not_kept": 0,
        "unknown": 0,
    }
    record.update(changes)
    return record


def test_any_user_can_record_an_agent_action(rig: Rig) -> None:
    answer = rig.client(USER).send("agent_record", **_agent_record())
    assert answer.ok
    records = [r for r in read_records(rig.folder / "audit") if r["kind"] == "agent"]
    assert answer.result == {"seq": records[-1]["seq"]}
    assert records[-1]["data"] == {**_agent_record(), "user": USER.user, "pid": USER.pid}


def test_a_record_from_an_earlier_hook_without_the_command_is_accepted(rig: Rig) -> None:
    record = _agent_record()
    assert "command" not in record
    assert rig.client(USER).send("agent_record", **record).ok
    with_command = _agent_record(command="git commit -m [REDACTED:generic-secret]")
    assert rig.client(USER).send("agent_record", **with_command).ok
    assert rig.client(USER).send("agent_record", **_agent_record(command="x" * 600)).error is (
        ErrorCode.BAD_REQUEST
    )


def test_a_malformed_agent_record_is_refused(rig: Rig) -> None:
    answer = rig.client(USER).send("agent_record", **_agent_record(verdict="maybe"))
    assert answer.error is ErrorCode.BAD_REQUEST
    assert not [r for r in read_records(rig.folder / "audit") if r["kind"] == "agent"]


def test_agent_records_are_limited_per_minute(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    from prohori.endpoint.service import core as core_module

    monkeypatch.setattr(core_module, "AGENT_RECORDS_PER_MINUTE", 2)
    client = rig.client(USER)
    assert [client.send("agent_record", **_agent_record()).ok for _ in range(4)] == [
        True,
        True,
        False,
        False,
    ]
    rig.machine.advance(60)
    assert client.send("agent_record", **_agent_record()).ok
    last = [r for r in read_records(rig.folder / "audit") if r["kind"] == "agent"][-1]
    assert last["data"]["dropped_before"] == 2


def test_agent_records_are_limited_per_hour(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    from prohori.endpoint.service import core as core_module

    monkeypatch.setattr(core_module, "AGENT_RECORDS_PER_HOUR", 3)
    client = rig.client(USER)
    results = []
    for _ in range(4):
        results.append(client.send("agent_record", **_agent_record()).ok)
        rig.machine.advance(61)
    assert results == [True, True, True, False]
    rig.machine.advance(3600)
    assert client.send("agent_record", **_agent_record()).ok


def test_an_oversized_agent_record_is_refused(rig: Rig) -> None:
    item = {
        "kind": "file",
        "target": "\u0995" * 1000,  # written ASCII-escaped: six bytes a character
        "kept": True,
        "before": None,
        "after": None,
        "diff_sha256": None,
        "added": 0,
        "removed": 0,
    }
    answer = rig.client(USER).send("agent_record", **_agent_record(items=[item] * 10))
    assert answer.error is ErrorCode.BAD_REQUEST
    assert "too large" in answer.message


def test_a_failing_command_never_crashes_the_service(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken() -> dict[str, object]:
        msg = "disk full"
        raise OSError(msg)

    monkeypatch.setattr(rig.core, "status", broken)
    answer = rig.client().send("status")
    assert answer.error is ErrorCode.FAILED
    assert "disk full" in answer.message
    assert rig.client().send("ping").ok


# ---------------------------------------------------------------------- events, actions, policy


def _office_shell(machine: FakeOS) -> int:
    word = machine.start_process(WORD, signer="Microsoft Corporation")
    machine.advance(4)
    shell = machine.start_process("C:\\Windows\\System32\\cmd.exe", parent=word.pid)
    return shell.pid


def test_events_flow_to_the_response_engine_and_undo_goes_through_ipc(tmp_path: Path) -> None:
    rig = Rig(tmp_path, ENFORCE)
    try:
        assert rig.core.status()["mode"] == "enforce"
        _office_shell(rig.machine)
        rig.core.feed(rig.machine.take_events())
        assert len(rig.machine.firewall_rules()) == 2
        actions = rig.client().send("actions").result
        assert [a["action"] for a in actions] == ["isolate_host"]
        missing = rig.client(ADMIN).send("undo", id="act-999")
        assert missing.error is ErrorCode.NOT_FOUND
        undone = rig.client(ADMIN).send("undo", id=actions[0]["id"])
        assert undone.ok
        assert undone.result[0]["ok"]
        assert rig.machine.firewall_rules() == []
        assert rig.client().send("actions", all=True).result[0]["state"] == "undone"
    finally:
        assert rig.log is not None
        rig.log.close()


def test_release_all_and_reset_breaker_through_ipc(tmp_path: Path) -> None:
    rig = Rig(tmp_path, ENFORCE)
    try:
        _office_shell(rig.machine)
        rig.core.feed(rig.machine.take_events())
        released = rig.client(ADMIN).send("release_all")
        assert [r["ok"] for r in released.result] == [True]
        rig.core.engine.breaker.tripped = True
        assert rig.client(ADMIN).send("reset_breaker").result == {"breaker_tripped": False}
        assert not rig.core.engine.breaker.tripped
    finally:
        assert rig.log is not None
        rig.log.close()


def test_release_only_containment_through_ipc(tmp_path: Path) -> None:
    rig = Rig(tmp_path, ENFORCE)
    try:
        _office_shell(rig.machine)
        rig.core.feed(rig.machine.take_events())
        bad = rig.client(ADMIN).send("release_all", only="everything")
        assert bad.error is ErrorCode.BAD_REQUEST
        released = rig.client(ADMIN).send("release_all", only="containment")
        assert [(r["action"], r["ok"]) for r in released.result] == [("isolate_host", True)]
        assert rig.core.engine.in_effect() == []
    finally:
        assert rig.log is not None
        rig.log.close()


def test_policy_reload_and_a_broken_policy_file(rig: Rig) -> None:
    rig.policy_file.write_text(ENFORCE, encoding="utf-8")
    answer = rig.client(ADMIN).send("reload_policy")
    assert answer.result == {"reloaded": True, "mode": "enforce", "problems": []}
    assert rig.core.status()["mode"] == "enforce"
    assert rig.core.path.policy.mode.value == "enforce"
    rig.policy_file.write_text("version: 1\nmode: maximum\n", encoding="utf-8")
    broken = rig.client(ADMIN).send("reload_policy").result
    assert broken["reloaded"] is False
    assert broken["problems"]
    assert rig.core.status()["mode"] == "enforce"  # the policy in force stays
    assert rig.core.status()["policy_problems"]


def test_a_broken_policy_at_start_falls_back_to_observe(tmp_path: Path) -> None:
    rig = Rig(tmp_path, "version: 1\nmode: maximum\n")
    try:
        status = rig.core.status()
        assert status["mode"] == "observe"
        assert status["policy_problems"]
        assert rig.heartbeats()[0]["policy_problems"]
    finally:
        assert rig.log is not None
        rig.log.close()


def test_a_removed_policy_file_reloads_the_built_in_policy(rig: Rig) -> None:
    rig.policy_file.write_text(ENFORCE, encoding="utf-8")
    rig.client(ADMIN).send("reload_policy")
    rig.policy_file.unlink()
    assert rig.client(ADMIN).send("reload_policy").result["mode"] == "observe"


# ---------------------------------------------------------------------- heartbeat and gaps


def test_heartbeats_follow_the_interval(rig: Rig) -> None:
    for _ in range(150):
        rig.machine.advance(1)
        rig.core.tick()
    phases = [h["phase"] for h in rig.heartbeats()]
    assert phases == ["start", "beat", "beat"]


def test_a_service_killed_without_notice_is_reported_at_the_next_start(rig: Rig) -> None:
    rig.machine.advance(61)
    rig.core.tick()
    rig.kill()
    rig.machine.advance(10 * 60)
    core = rig.start()
    gap = core.status()["last_gap"]
    assert gap is not None
    assert gap["seconds"] == 600
    assert rig.heartbeats()[-1]["gap"]["seconds"] == 600


def test_a_shutdown_or_sleep_is_not_a_gap(rig: Rig) -> None:
    rig.core.on_stop("shutdown")
    rig.kill()
    rig.machine.advance(8 * 3600)
    assert rig.start().gap is None
    rig.core.on_power("sleep")
    rig.kill()
    rig.machine.advance(3600)
    core = rig.start()
    assert core.gap is None
    core.on_power("wake")
    with pytest.raises(ValueError, match="power state"):
        core.on_power("hibernate-ish")


def test_a_quick_restart_is_not_a_gap(rig: Rig) -> None:
    rig.kill()
    rig.machine.advance(90)
    assert rig.start().gap is None


def test_start_settles_what_the_journal_left_open(tmp_path: Path) -> None:
    rig = Rig(tmp_path, ENFORCE)
    try:
        _office_shell(rig.machine)
        rig.core.feed(rig.machine.take_events())
        assert len(rig.machine.firewall_rules()) == 2
        rig.kill()
        rig.machine.advance(16 * 60)  # past the 15-minute TTL while the service was down
        rig.start()
        assert rig.machine.firewall_rules() == []
    finally:
        if rig.log is not None:
            rig.log.close()
