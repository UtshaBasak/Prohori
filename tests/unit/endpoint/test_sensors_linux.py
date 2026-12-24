# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Linux' live events with a made-up kernel and journal."""

import errno
import json
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from prohori.endpoint.sensors import Channel, SensorHub
from prohori.endpoint.sensors import linux as x
from prohori.endpoint.sensors.hub import POLLER, ChannelState
from prohori.endpoint.sensors.poller import ProcessInfo, ProcessPoller
from prohori.parsers.base import ParseError
from prohori.schema import Event

T0 = datetime(2026, 12, 24, 9, 0, 0, tzinfo=UTC)
MICRO = int(T0.timestamp()) * 10**6


def kernel(pid: int, what: int = x.PROC_EVENT_EXEC, idx: int = 1) -> bytes:
    body = x._EVENT.pack(what, 0, 12345) + x._IDS.pack(pid + 1, pid) + b"\0" * 16
    message = x._CN.pack(idx, 1, 0, 0, len(body), 0) + body
    return x._NLMSG.pack(x._NLMSG.size + len(message), x.NLMSG_DONE, 0, 0, 0) + message


class Socket:
    def __init__(self, *items: tuple[bytes, int] | OSError) -> None:
        self.items = deque(items)
        self.closed = False

    def settimeout(self, seconds: float) -> None:
        pass

    def recvfrom(self, size: int) -> tuple[bytes, tuple[int, int]]:
        assert size
        if not self.items:
            raise TimeoutError
        item = self.items.popleft()
        if isinstance(item, OSError):
            raise item
        return item[0], (item[1], 1)

    def close(self) -> None:
        self.closed = True


def program(pid: int) -> ProcessInfo | None:
    if pid == 404:
        return None  # it has ended already
    return ProcessInfo(
        pid,
        1_700_000_000.0,
        "sh",
        "/usr/bin/dash",
        "sh -c id",
        10,
        "www-data",
        "nginx",
        "/usr/sbin/nginx",
    )


def starts(*items: tuple[bytes, int] | OSError) -> x.ProcessStarts:
    return x.ProcessStarts(Socket(*items), read=program, now=lambda: T0)


def test_the_kernels_messages_are_read() -> None:
    assert x.executed(kernel(77) + kernel(78, what=1) + kernel(79)) == [77, 79]
    assert x.executed(kernel(77, idx=9)) == []
    assert x.executed(kernel(77)[:-20]) == []  # cut off
    assert x.executed(b"\0" * 40) == []
    assert len(x.listen_message(5)) == 40


def test_a_program_start_with_its_parent() -> None:
    events = starts((kernel(77), 0)).wait(0.1)
    assert [e.record_id for e in events] == [1]
    event = x.LinuxEventParser("PC01").parse_rendered(events[0].xml, f"{x.PROCESS_CHANNEL}:1")
    assert event is not None
    assert (event.event.action, event.log_source, event.host) == (
        "process.created",
        "linux-proc",
        "pc01",
    )
    assert event.timestamp == T0
    assert event.process is not None
    assert (event.process.pid, event.process.command_line) == (77, "sh -c id")
    assert event.process.parent is not None
    assert (event.process.parent.pid, event.process.parent.name) == (10, "nginx")
    assert event.user.name == "www-data"


def test_only_the_kernel_is_believed_and_ended_programs_are_left_out() -> None:
    assert starts((kernel(77), 4321), (kernel(404), 0)).wait(0.1) == []


def test_what_the_kernel_dropped_is_counted() -> None:
    feed = starts(OSError(errno.ENOBUFS, "full"), (kernel(77), 0))
    assert len(feed.wait(0.1)) == 1
    assert (feed.take_lost(), feed.take_lost()) == (1, 0)
    with pytest.raises(OSError, match="gone"):
        starts(OSError(errno.EBADF, "gone")).wait(0.1)
    feed.close()
    assert feed.connection.closed


def entry(message: str, at: int = MICRO, **fields: Any) -> bytes:
    data = {
        "__REALTIME_TIMESTAMP": str(at),
        "SYSLOG_IDENTIFIER": "sshd",
        "_HOSTNAME": "pc01",
        "_PID": "900",
        "_UID": "0",
        "MESSAGE": message,
        **fields,
    }
    return json.dumps(data).encode() + b"\n"


FAILED = "Failed password for root from 203.0.113.9 port 4242 ssh2"


def journal(*parts: bytes | None, after: int | None = None) -> x.JournalEntries:
    left = deque(parts)
    return x.JournalEntries(lambda _: left.popleft() if left else b"", lambda: None, after=after)


def test_a_failed_sign_in_from_the_journal() -> None:
    whole = entry(FAILED)
    feed = journal(whole[:50], whole[50:])  # a line may come in two pieces
    assert feed.wait(0.1) == []
    (event,) = feed.wait(0.1)
    assert event.record_id == MICRO
    parsed = x.LinuxEventParser().parse_rendered(event.xml, f"{x.JOURNAL_CHANNEL}:{MICRO}")
    assert parsed is not None
    assert str(parsed.source.ip) == "203.0.113.9"
    assert parsed.event.outcome == "failure"


def test_an_entry_anybody_could_have_written_does_not_count() -> None:
    forged = entry(FAILED, _UID="1000", _EXE="/usr/bin/logger")
    nameless = entry(FAILED, _UID=None)
    sudo = entry("x", _UID="1000", _EXE="/usr/bin/sudo", SYSLOG_IDENTIFIER="sudo")
    assert len(journal(forged + nameless + sudo).wait(0.1)) == 1


def test_reading_goes_on_after_the_mark() -> None:
    feed = journal(
        entry("a", MICRO) + entry("b", MICRO + 5) + entry("c", MICRO + 5) + b"junk\n", after=MICRO
    )
    assert [e.record_id for e in feed.wait(0.1)] == [MICRO + 5, MICRO + 6]  # never one twice
    command = x.journal_command(MICRO + 5)
    assert command[0] == x.JOURNALCTL
    assert f"--since=@{MICRO // 10**6}.000005" in command
    assert "--lines=0" in x.journal_command(None)


def test_the_first_look_after_a_restart_waits_for_what_was_missed() -> None:
    waited: list[float] = []

    def read(timeout: float) -> bytes:
        waited.append(timeout)
        return b""

    for after in (None, MICRO):
        feed = x.JournalEntries(read, lambda: None, after=after)
        feed.wait(0.1)
        feed.wait(0.1)
    assert waited == [0.1, 0.1, x.CATCH_UP_SECONDS, 0.1]


def test_a_journal_that_ends_is_an_error() -> None:
    with pytest.raises(OSError, match="ended"):
        journal(None).wait(0.1)


@pytest.mark.parametrize(
    "text", ["", "[]", "{}", '{"seen": "x"}', '{"seen": "2026-12-24T09:00:00+00:00"}']
)
def test_a_broken_process_line(text: str) -> None:
    with pytest.raises(ParseError):
        x.LinuxEventParser().parse_rendered(text, f"{x.PROCESS_CHANNEL}:1")


class Source:
    """Delivers what it is given, then nothing."""

    def __init__(self, feeds: dict[str, Any]) -> None:
        self.feeds = feeds

    def subscribe(self, channel: Channel, after: int | None) -> tuple[Any, None]:
        assert after is None
        return self.feeds[channel.name], None


def test_the_hub_feeds_both_and_does_not_poll(
    wait_until: Callable[[Callable[[], bool]], None],
) -> None:
    clock = [T0]
    hub = SensorHub(
        Source(
            {
                x.PROCESS_CHANNEL: starts(OSError(errno.ENOBUFS, "full"), (kernel(77), 0)),
                x.JOURNAL_CHANNEL: journal(entry(FAILED, MICRO + 1000)),
            }
        ),
        channels=x.LINUX_CHANNELS,
        parser=x.LinuxEventParser("pc01"),
        process_channel=x.PROCESS_CHANNEL,
        now=lambda: clock[0],
        poller=ProcessPoller(lambda: []),
    )
    fed: list[Event] = []
    hub.start()
    try:
        wait_until(lambda: all(c["received"] for c in hub.status()["channels"][:2]))
        clock[0] = T0 + timedelta(seconds=5)
        wait_until(lambda: hub.drain(fed.extend, 0.01) >= 0 and len(fed) == 2)
    finally:
        hub.stop()
    assert [e.log_source for e in fed] == ["linux-proc", "sshd"]
    status = hub.status()
    assert status["channels"][0]["dropped"] == 1
    assert any("dropped" in gap for gap in status["gaps"])
    assert not any("Sysmon" in gap for gap in status["gaps"])
    assert (
        next(c for c in status["channels"] if c["name"] == POLLER)["state"]
        != ChannelState.FAILED.value
    )


@pytest.fixture
def wait_until() -> Callable[[Callable[[], bool]], None]:
    import time

    def wait(done: Callable[[], bool]) -> None:
        deadline = time.monotonic() + 30
        while not done():
            assert time.monotonic() < deadline
            time.sleep(0.01)

    return wait
