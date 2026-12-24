# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Messages on the screen (step 80a), with a made-up screen: no test opens a window."""

import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.os import FakeOS
from prohori.endpoint.policy import Action, parse_policy
from prohori.endpoint.policy.model import MessageSettings
from prohori.endpoint.response.engine import Handled, Result, Status
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore, screen_linux
from prohori.endpoint.service.messages import (
    FOOTER,
    MAX_NOTES,
    ScreenMessages,
    Shown,
    compose,
    name_of,
    notes_for,
)
from prohori.schema import Alert, Severity

NOW = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
EXE = "C:\\Users\\me\\AppData\\Local\\Temp\\update.exe"


def _alert(
    severity: Severity = Severity.HIGH, rule: str = "PRH-TEST-001", exe: str = EXE, n: int = 1
) -> Alert:
    return Alert(
        detector_id=rule,
        title="A program hides its command",
        severity=severity,
        event_ids=(f"evt-{n}",),
        entities={"process.pid": "10", "process.executable": exe, "destination.ip": "192.0.2.7"},
        first_seen=NOW,
        last_seen=NOW,
    )


def _did(action: Action, status: Status = Status.DONE, id_: str = "act-7") -> Handled:
    return Handled((Result(action, status, id_, "ok"),))


class Screen:
    """Remembers what it was asked to show."""

    def __init__(self) -> None:
        self.answer = Shown.READ
        self.texts: list[str] = []
        self.now = NOW
        self.settings = MessageSettings()
        self.questions = {"prop-3"}
        self.messages = ScreenMessages(
            self.show, lambda: self.settings, lambda: self.now, open_questions=self.questions
        )
        self.messages._start = lambda: None  # type: ignore[method-assign]  # steps by hand

    def show(self, _title: str, text: str, _seconds: int) -> Shown:
        self.texts.append(text)
        return self.answer


# ---------------------------------------------------------------------- the words


def test_what_was_done_is_told_with_the_way_back() -> None:
    (note,) = notes_for(_alert(), _did(Action.SUSPEND_PROCESS), NOW, Severity.CRITICAL)
    text = compose([note])
    assert "Prohori froze a program: update.exe" in text
    assert "Why: A program hides its command" in text
    assert "prohori respond undo act-7" in text
    assert text.endswith(FOOTER)


def test_a_question_comes_first_and_names_both_answers() -> None:
    done = notes_for(_alert(), _did(Action.BLOCK_ADDRESS), NOW, None)
    asked = notes_for(_alert(), _did(Action.SUSPEND_PROCESS, Status.PROPOSED, "prop-3"), NOW, None)
    text = compose([*done, *asked])
    assert text.startswith("Prohori asks: freeze a program: update.exe?")
    assert "respond approve prop-3" in text
    assert "respond decline prop-3" in text
    assert "blocked an address: 192.0.2.7" in text


def test_what_failed_is_told_and_copies_are_not() -> None:
    (failed,) = notes_for(_alert(), _did(Action.QUARANTINE_FILE, Status.FAILED, ""), NOW, None)
    assert failed.what == "Prohori could not put a file aside: update.exe"
    assert "Look at it yourself" in compose([failed])
    assert notes_for(_alert(), _did(Action.SNAPSHOT_TARGETS), NOW, None) == []


def test_the_whole_pc_needs_no_name() -> None:
    (note,) = notes_for(_alert(), _did(Action.ISOLATE_HOST), NOW, None)
    assert note.what == "Prohori cut this PC off the network"


@pytest.mark.parametrize(
    ("severity", "lowest", "told"),
    [
        (Severity.CRITICAL, Severity.CRITICAL, 1),
        (Severity.HIGH, Severity.CRITICAL, 0),
        (Severity.HIGH, Severity.MEDIUM, 1),
        (Severity.CRITICAL, None, 0),
    ],
)
def test_alerts_alone_are_told_from_the_chosen_severity(
    severity: Severity, lowest: Severity | None, told: int
) -> None:
    notes = notes_for(_alert(severity), Handled(()), NOW, lowest)
    assert len(notes) == told
    if notes:
        assert "Nothing was done" in compose(notes)


def test_names_of_an_attacker_stay_one_short_line() -> None:
    bidi = "\u202e"
    for hostile in (f"C:\\x\\{bidi}a\x00\x07b", "/tmp/a\nb", "x" * 5000):  # noqa: S108
        name = name_of(hostile)
        assert len(name) <= 60
        assert not any(c in name for c in f"\n\r\x00\x07{bidi}")


def test_many_notes_are_counted_not_written_out() -> None:
    notes = [
        note
        for n in range(9)
        for note in notes_for(_alert(), _did(Action.SUSPEND_PROCESS, id_=f"act-{n}"), NOW, None)
    ]
    text = compose(notes)
    assert text.count("froze a program") == 3
    assert "And 6 more" in text


# ---------------------------------------------------------------------- one window at a time


def test_a_flood_of_alerts_gives_few_windows() -> None:
    screen = Screen()
    for n in range(500):
        screen.messages.alert(_alert(n=n), _did(Action.SUSPEND_PROCESS, id_=f"act-{n}"))
        if n % 10 == 0:
            screen.messages.step()
    assert len(screen.texts) == screen.settings.per_hour
    status = screen.messages.status()
    assert status["waiting"] == MAX_NOTES
    assert status["dropped"] > 0
    screen.now += timedelta(hours=1)
    screen.messages.step()
    assert "And 47 more" in screen.texts[-1]
    assert screen.messages.status()["waiting"] == 0


def test_the_same_alert_is_told_once_an_hour() -> None:
    screen = Screen()
    for _ in range(3):
        screen.messages.alert(_alert(Severity.CRITICAL), Handled(()))
        screen.messages.step()
    assert len(screen.texts) == 1
    screen.now += timedelta(hours=1)
    screen.messages.alert(_alert(Severity.CRITICAL), Handled(()))
    screen.messages.step()
    assert len(screen.texts) == 2


def test_nothing_is_lost_while_nobody_is_there() -> None:
    screen = Screen()
    screen.answer = Shown.NOBODY
    screen.messages.alert(_alert(), _did(Action.SUSPEND_PROCESS))
    assert screen.messages.step() > 0
    assert screen.messages.status() == {
        "screen": True,
        "shown": 0,
        "waiting": 1,
        "dropped": 0,
        "last": "nobody",
    }
    screen.answer = Shown.UNREAD
    assert screen.messages.step() == 0
    screen.answer = Shown.READ
    screen.messages.alert(_alert(), _did(Action.BLOCK_ADDRESS, id_="act-9"))
    screen.messages.step()
    assert "act-7" in screen.texts[-1]
    assert "act-9" in screen.texts[-1]
    assert screen.messages.status()["waiting"] == 0


def test_an_answered_question_is_not_shown_any_more() -> None:
    screen = Screen()
    screen.messages.alert(_alert(), _did(Action.SUSPEND_PROCESS, Status.PROPOSED, "prop-3"))
    screen.questions.clear()
    screen.messages.step()
    assert screen.texts == []


def test_old_notes_are_dropped() -> None:
    screen = Screen()
    screen.messages.alert(_alert(), _did(Action.SUSPEND_PROCESS))
    screen.now += timedelta(hours=25)
    screen.messages.step()
    assert screen.texts == []


def test_a_screen_that_fails_ends_nothing() -> None:
    screen = Screen()

    def broken(*_args: object) -> Shown:
        raise OSError

    screen.messages._show = broken
    screen.messages.alert(_alert(), _did(Action.SUSPEND_PROCESS))
    assert screen.messages.step() > 0
    assert screen.messages.status()["last"] == "failed"


def test_the_policy_turns_it_off() -> None:
    screen = Screen()
    screen.messages.alert(_alert(), _did(Action.SUSPEND_PROCESS))
    screen.settings = MessageSettings(screen=False)
    screen.messages.alert(_alert(), _did(Action.SUSPEND_PROCESS, id_="act-8"))
    screen.messages.step()
    assert screen.texts == []
    assert screen.messages.status()["waiting"] == 0


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (None, MessageSettings()),
        ({"screen": False}, MessageSettings(screen=False)),
        ({"alerts": "none", "per_hour": 2}, MessageSettings(alerts=None, per_hour=2)),
        ({"alerts": "high"}, MessageSettings(alerts=Severity.HIGH)),
        ({"per_hour": 0}, None),
        ({"alerts": "loud"}, None),
    ],
)
def test_the_policy_file(text: dict[str, Any] | None, expected: MessageSettings | None) -> None:
    document = {"version": 1} | ({"messages": text} if text is not None else {})
    policy, errors = parse_policy(document)
    if expected is None:
        assert errors
    else:
        assert policy is not None
        assert policy.messages == expected


# ---------------------------------------------------------------------- in the service

POLICY = """version: 1
mode: enforce
playbooks:
  - id: freeze
    when: {rule: PRH-C2-002}
    do: [suspend_process]
    mode: enforce
"""


def test_the_service_shows_what_it_froze_on_another_thread(tmp_path: Path) -> None:
    import threading

    machine = FakeOS()
    texts: list[str] = []
    seen, may_close = threading.Event(), threading.Event()

    def show(_title: str, text: str, _seconds: int) -> Shown:
        texts.append(text)
        seen.set()
        may_close.wait(10)
        return Shown.READ

    policy = tmp_path / "policy.yml"
    policy.write_text(POLICY, encoding="utf-8")
    log = AuditLog(
        tmp_path / "audit", clock=machine.now, keys=MemoryKeyStore(b"m" * 32), fsync=False
    )
    core = ServiceCore(machine, log, builtin(), policy_file=policy, screen=show)
    core.start()
    try:
        exe = "C:\\Users\\me\\miner.exe"
        machine.start_process(exe, command_line="miner.exe --algo=kawpow")
        core.feed(machine.take_events())
        assert seen.wait(10), "nothing was shown"
        core.tick()  # a window that is open holds nobody up
        assert "froze a program: miner.exe" in texts[0]
        assert core.status()["messages"]["waiting"] == 1
    finally:
        may_close.set()
        core.on_stop("test")
        log.close()


# ---------------------------------------------------------------------- Linux

on_linux = pytest.mark.skipif(sys.platform != "linux", reason="sockets with an owner")


def test_markup_in_a_name_reaches_no_desktop() -> None:
    words = screen_linux.arguments("Prohori", 'froze <a href="x">me</a> & more')
    assert 'froze &lt;a href="x"&gt;me&lt;/a&gt; &amp; more' in words
    assert words[0] == "/usr/bin/busctl"


def test_without_a_bus_nobody_is_there(tmp_path: Path) -> None:
    for user in (None, 1000):
        assert screen_linux.for_user(user, runtime=tmp_path)("t", "x", 5) is Shown.NOBODY
    (tmp_path / "1000").mkdir()
    (tmp_path / "1000" / "bus").write_text("a file, not a socket")
    assert screen_linux.bus_of(1000, tmp_path) is None


@on_linux
def test_it_is_sent_as_the_user(tmp_path: Path) -> None:
    import os
    import socket

    user = os.getuid()  # type: ignore[attr-defined,unused-ignore]
    (tmp_path / str(user)).mkdir()
    calls: list[dict[str, Any]] = []

    def run(words: list[str], **how: Any) -> "subprocess.CompletedProcess[bytes]":
        calls.append({"words": words, **how})
        return subprocess.CompletedProcess(words, len(calls) - 1)

    with socket.socket(socket.AF_UNIX) as bus:  # type: ignore[attr-defined,unused-ignore]
        bus.bind(str(tmp_path / str(user) / "bus"))
        show = screen_linux.for_user(user, run=run, runtime=tmp_path)
        assert show("Prohori", "text", 300) is Shown.READ
        assert show("Prohori", "text", 300) is Shown.FAILED
        assert screen_linux.bus_of(user + 1, tmp_path) is None

        def slow(*_a: object, **_k: object) -> Any:
            raise subprocess.TimeoutExpired("busctl", 5)

        assert screen_linux.for_user(user, run=slow, runtime=tmp_path)("t", "x", 5) is Shown.FAILED
    assert set(calls[0]["env"]) == {"DBUS_SESSION_BUS_ADDRESS", "LC_ALL"}
    assert screen_linux.user_group(user) >= 0
