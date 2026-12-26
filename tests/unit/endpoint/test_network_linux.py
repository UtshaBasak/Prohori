# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Connections and names on Linux (step 92a), with a made-up trace of the kernel and a made-up
resolver. No connection is opened."""

# Made-up paths of temporary folders; nothing is written there.
# ruff: noqa: S108

import json
from collections import deque
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.connections import Row
from prohori.endpoint.os import FakeOS
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.scenario import builtin
from prohori.endpoint.sensors import linux_network as n
from prohori.endpoint.sensors.hub import ChannelState, SubscribeError
from prohori.endpoint.sensors.linux import LinuxEventParser
from prohori.endpoint.sensors.poller import ProcessInfo
from prohori.endpoint.service import ServiceCore
from prohori.endpoint.service import linux as service
from prohori.parsers.base import ParseError
from prohori.schema import Event

T0 = datetime(2026, 12, 25, 9, 0, 0, tzinfo=UTC)


def line(
    thread: int, there: str, port: int, *, here: str = "192.0.2.10", state: str = "TCP_SYN_SENT"
) -> str:
    six = ":" in there
    four, four_here = ("0.0.0.0", "0.0.0.0") if six else (there, here)  # noqa: S104 - as the kernel writes it
    six_there = there if six else f"::ffff:{there}"
    six_here = "2001:db8::10" if six else f"::ffff:{here}"
    old = "TCP_CLOSE" if state == "TCP_SYN_SENT" else "TCP_SYN_RECV"
    return (
        f"         my tool-{thread}    [003] ..s2. 136020.215860: inet_sock_set_state: "
        f"family=AF_INET{'6' if six else ''} protocol=IPPROTO_TCP sport=40000 dport={port} "
        f"saddr={four_here} daddr={four} saddrv6={six_here} daddrv6={six_there} "
        f"oldstate={old} newstate={state}\n"
    )


def test_a_program_cannot_name_itself_after_another() -> None:
    """Its own name stands first in the kernel's line, and it may be anything."""
    told = line(4711, "203.0.113.9", 443).replace("my tool-", "-1 [0]-")
    match = n._LINE.search(told)
    assert match is not None
    assert match["thread"] == "4711"


class Trace:
    def __init__(self, *texts: str) -> None:
        self.waiting = deque(text.encode() for text in texts)
        self.closed = False

    def read(self, timeout: float) -> bytes:
        assert timeout >= 0
        return self.waiting.popleft() if self.waiting else b""

    def close(self) -> None:
        self.closed = True


def program(pid: int) -> ProcessInfo | None:
    if pid == 404:
        return None
    return ProcessInfo(pid, 1_700_000_000.0, "tool", "/opt/tool", "tool x", 1, "amina")


class Rig:
    def __init__(self) -> None:
        self.at = 100.0
        self.trace = Trace()
        self.names = n.Names(lambda: self.at)
        self.asked: list[int] = []

        def read(pid: int) -> ProcessInfo | None:
            self.asked.append(pid)
            return program(pid)

        programs = n.Programs(read, lambda thread: thread // 10 * 10, lambda: self.at)
        self.source = n.Connections(self.trace, programs, self.names, now=lambda: T0)

    def told(self, *texts: str) -> list[Event]:
        self.trace.waiting.extend(text.encode() for text in texts)
        return [n.event_of(e.xml, "pc") for e in self.source.wait(0.1)]


@pytest.fixture
def rig() -> Rig:
    return Rig()


# ---------------------------------------------------------------------- connections


def test_a_connection_names_the_program_not_the_thread(rig: Rig) -> None:
    (event,) = rig.told(line(77, "198.51.100.9", 443))
    assert event.event.action == "network.connection"
    assert event.process is not None
    assert (event.process.pid, event.process.executable) == (70, "/opt/tool")
    assert event.user is not None
    assert event.user.name == "amina"
    assert event.destination is not None
    assert (str(event.destination.ip), event.destination.port) == ("198.51.100.9", 443)
    assert event.extra["initiated"] == "true"
    (six,) = rig.told(line(77, "2001:db8::7", 443))
    assert six.destination is not None
    assert str(six.destination.ip) == "2001:db8::7"
    assert rig.asked == [70], "a busy program is read once in a while only"
    rig.at += 3
    rig.told(line(77, "198.51.100.9", 443))
    assert rig.asked == [70, 70]


def test_somebody_who_connects_to_this_pc_has_no_program(rig: Rig) -> None:
    (event,) = rig.told(line(77, "198.51.100.9", 51000, state="TCP_ESTABLISHED"))
    assert event.extra["initiated"] == "false"
    assert event.source is not None
    assert str(event.source.ip) == "198.51.100.9"
    assert event.destination is not None
    assert (str(event.destination.ip), event.destination.port) == ("192.0.2.10", 40000)
    assert event.process is None or event.process.pid is None


def test_what_stays_inside_and_what_is_no_line_is_left_out(rig: Rig) -> None:
    assert rig.told(line(77, "127.0.0.1", 9), line(77, "::1", 9), "# tracer: nop\n", "\n") == []
    assert rig.told(line(77, "127.0.0.1", 9).replace("daddr=127.0.0.1", "daddr=nonsense")) == []


def test_a_line_in_two_parts_and_lost_ones(rig: Rig) -> None:
    whole = line(77, "198.51.100.9", 443)
    assert rig.told(whole[:80]) == []
    assert len(rig.told(whole[80:])) == 1
    assert rig.told("CPU:3 [LOST 128 EVENTS]\n") == []
    assert (rig.source.take_lost(), rig.source.take_lost()) == (128, 0)
    rig.source.close()
    assert rig.trace.closed


def test_a_program_that_ended_keeps_its_number(rig: Rig) -> None:
    (event,) = rig.told(line(404, "198.51.100.9", 443).replace("-404 ", "-400 "))
    assert event.process is not None
    assert event.process.pid == 400


def test_a_process_of_a_thread(tmp_path: Path) -> None:
    (tmp_path / "77").mkdir()
    (tmp_path / "77/status").write_text("Name:\tx\nTgid:\t70\nPid:\t77\n", encoding="utf-8")
    assert n.process_of(77, tmp_path) == 70
    assert n.process_of(78, tmp_path) == 78


# ---------------------------------------------------------------------- the trace itself


def test_the_instance_is_made_and_taken_away(tmp_path: Path) -> None:
    assert n.find_trace((tmp_path,)) is None
    (tmp_path / n.EVENT).mkdir(parents=True)
    trace = n.find_trace((tmp_path / "none", tmp_path))
    assert trace == tmp_path
    # The kernel fills a new instance with files; here the test does.
    (tmp_path / "instances/prohori" / n.EVENT).mkdir(parents=True)
    own = n.switch_on(tmp_path)
    assert (own / n.EVENT / "enable").read_text() == "1"
    assert "newstate == 2" in (own / n.EVENT / "filter").read_text()
    n.switch_off(tmp_path)
    assert (own / n.EVENT / "enable").read_text() == "0"


def test_numbers_that_do_not_fit_are_refused() -> None:
    clock = iter(range(100))

    def tick() -> float:
        return float(next(clock))

    n.check_numbers(Trace("", line(77, "127.0.0.1", n.OWN_PORT)), lambda: 77, tick)
    with pytest.raises(SubscribeError, match="inside another system") as raised:
        n.check_numbers(Trace(line(4001, "127.0.0.1", n.OWN_PORT)), lambda: 77, tick)
    assert raised.value.state is ChannelState.MISSING
    with pytest.raises(SubscribeError, match="stays empty"):
        n.check_numbers(Trace(line(77, "198.51.100.9", 443)), lambda: 77, tick)


# ---------------------------------------------------------------------- names


def answer(name: str, *addresses: list[int], rcode: int | None = None) -> bytes:
    told: dict[str, Any] = {"question": [{"class": 1, "type": 1, "name": name}]}
    told["answer"] = [
        {"rr": {"key": {"class": 1, "type": 1 if len(a) == 4 else 28, "name": "cdn"}, "address": a}}
        for a in addresses
    ]
    if rcode is not None:
        told["rcode"] = rcode
    return json.dumps({"parameters": told, "continues": True}).encode() + b"\0"


class Resolver:
    def __init__(self, *data: bytes) -> None:
        self.data = deque(data)

    def settimeout(self, seconds: float) -> None:
        assert seconds >= 0

    def recv(self, size: int) -> bytes:
        assert size
        if not self.data:
            raise TimeoutError
        return self.data.popleft()

    def close(self) -> None:
        self.data.clear()


def test_a_name_is_given_to_the_program_that_goes_there(rig: Rig) -> None:
    whole = answer("Shop.Example.com.", [198, 51, 100, 9], [0x20, 1, 0xD, 0xB8, *[0] * 11, 7])
    looked = n.LookedUp(Resolver(whole[:30], whole[30:]), rig.names, now=lambda: T0)
    assert looked.wait(0.1) == []
    assert looked.wait(0.1) == []
    assert looked.wait(0.1) == []
    query, connection = rig.told(line(77, "198.51.100.9", 443))
    assert query.event.action == "dns.query"
    assert query.dns is not None
    assert query.dns.question == "shop.example.com"
    assert query.process is not None
    assert query.process.pid == 70
    assert connection.destination is not None
    assert connection.destination.domain == "shop.example.com"
    # The name is told once for each program, and forgotten after a while.
    assert [e.event.action for e in rig.told(line(77, "2001:db8::7", 443))] == [
        "network.connection"
    ]
    rig.at += 601
    (late,) = rig.told(line(77, "198.51.100.9", 443))
    assert late.destination is not None
    assert late.destination.domain is None


def test_a_name_that_does_not_exist_is_told_without_a_program(rig: Rig) -> None:
    data = [answer("qzxkvw.example", rcode=3), answer("qzxkvw.example", rcode=3)]
    looked = n.LookedUp(Resolver(b"".join(data)), rig.names, now=lambda: T0)
    (told,) = looked.wait(0.1)
    event = n.event_of(told.xml, "pc")
    assert event.extra["query_status"] == "9003"
    assert event.process is None or event.process.pid is None


ODD_ADDRESS = (
    b'{"parameters":{"question":[{"name":"x.example"}],"answer":[{"rr":{"key":{"type":1},'
    b'"address":[1,2,3,999]}}]}}\0'
)


@pytest.mark.parametrize(
    "data",
    [
        b"not json\0",
        b"[]\0",
        b'{"parameters":{"ready":true}}\0',
        b'{"parameters":{"question":[{"class":1}]}}\0',
        b'{"parameters":{"question":[{"name":"x.example"}],"answer":[{"raw":"AA"},7,{"rr":{}}]}}\0',
        ODD_ADDRESS,
    ],
)
def test_odd_answers_break_nothing(rig: Rig, data: bytes) -> None:
    assert n.LookedUp(Resolver(data), rig.names, now=lambda: T0).wait(0.1) == []


def test_a_resolver_that_refuses_or_ends_is_told(rig: Rig) -> None:
    refusal = b'{"error":"org.varlink.service.PermissionDenied"}\0'
    for data, words in ((refusal, "refused"), (b"", "ended")):
        with pytest.raises(OSError, match=words):
            n.LookedUp(Resolver(data), rig.names, now=lambda: T0).wait(0.1)


def test_the_parser_reads_both_channels(rig: Rig) -> None:
    rig.trace.waiting.append(line(77, "198.51.100.9", 443).encode())
    (rendered,) = rig.source.wait(0.1)
    parser = LinuxEventParser("pc")
    event = parser.parse_rendered(rendered.xml, "connections:1")
    assert event is not None
    assert event.log_source == n.LOG_SOURCE
    with pytest.raises(ParseError, match="not a connection"):
        parser.parse_rendered("{}", "names:1")


# ---------------------------------------------------------------------- the service


@pytest.mark.parametrize(
    ("path", "vouched"),
    [
        ("/usr/bin/curl", True),
        ("/opt/app/app", True),
        ("/snap/firefox/1/firefox", True),
        ("/home/amina/.nvm/versions/node/v22/bin/node", True),
        ("/home/amina/.cache/x", False),
        ("/tmp/node", False),
        ("/dev/shm/x", False),
        ("/var/www/uploads/x", False),
        ("/memfd:x (deleted)", False),
    ],
)
def test_who_vouches_for_a_program(path: str, vouched: bool) -> None:
    assert (service.vouch(path) is Signature.VALID) is vouched


def test_the_lists_of_the_user(tmp_path: Path) -> None:
    passwd = tmp_path / "passwd"
    passwd.write_text("amina:x:1000:1::/home/amina:/bin/bash\n", encoding="utf-8")
    assert service.home_of_user(1000, passwd) == Path("/home/amina")
    assert service.home_of_user(1001, passwd) is None
    assert service.home_of_user(None, passwd) is None
    assert service.home_of_user(1000, tmp_path / "none") is None


class Core:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.rows: list[Row] = []
        keys = MemoryKeyStore(b"s" * 32)
        self.log = AuditLog(folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        policy = folder / "policy.yml"
        policy.write_text("version: 1\n", encoding="utf-8")
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            policy_file=policy,
            vouch=service.vouch,
            listeners=lambda: self.rows,
        )
        self.core.start()

    def rules(self) -> set[str]:
        records = read_records(self.folder / "audit")
        return {r["data"]["rule"] for r in records if r["kind"] == "alert"}

    def connect(self, path: str, address: str, port: int, seconds: float = 0) -> None:
        facts = {
            "seen": (self.machine.now() + timedelta(seconds=seconds)).isoformat(),
            "to": address,
            "port": port,
            "from": "192.0.2.10",
            "process": {"pid": 4242, "name": "x", "executable": path},
        }
        self.core.feed([n.event_of(json.dumps(facts), "pc")])


def test_the_rules_about_connections_work_with_these_events(tmp_path: Path) -> None:
    rig = Core(tmp_path)
    try:
        for port in range(1, 12):
            rig.connect("/opt/tool", "198.51.100.9", port)
        assert rig.rules() == {"PRH-SPREAD-002"}
        for last in range(1, 7):
            rig.connect("/opt/other", f"192.168.1.{last}", 22, 1)
        assert "PRH-SPREAD-001" in rig.rules()
        for visit in range(12):
            rig.connect("/home/amina/.cache/x", "203.0.113.9", 443, 10 + visit * 30)
        assert "PRH-C2-001" in rig.rules()
    finally:
        rig.log.close()


def test_a_shell_or_a_program_of_nobody_that_waits_is_told(tmp_path: Path) -> None:
    rig = Core(tmp_path)
    try:
        watch = rig.core.listen_watch
        assert watch is not None
        every = "0.0.0.0"  # noqa: S104 - as the system lists it
        rig.rows = [Row(1, "/usr/sbin/sshd", 22, every)]
        watch.run("start")
        rig.rows += [Row(2, "/usr/bin/nginx", 80, every), Row(3, "/tmp/x", 81, "127.0.0.1")]
        watch.run("every")
        assert rig.rules() == set()
        rig.rows.append(Row(4, "/usr/bin/ncat", 4444, every))
        watch.run("every")
        assert rig.rules() == {"PRH-NET-004"}
    finally:
        rig.log.close()
