# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which program connects to whom on Linux, and by which name (step 92a, ADR-0182).

**Connections** come from the kernel's own trace of TCP states
(``events/sock/inet_sock_set_state`` below ``/sys/kernel/tracing``): when a program begins to
connect, the kernel writes one line that names it. Prohori has an instance of the trace of its own,
so it changes nothing for others who use it, and has the kernel leave out every line that is not
about a beginning. Nothing is loaded into the kernel. The unit makes the instance before the
service starts, since the service itself may not write there (:func:`main`).

**Names** come from ``systemd-resolved``, which tells root every answer it gives. It does not say
who asked. So a name is given to the program that next connects to one of its addresses; one that
is looked up and never used, or does not exist, has no program.

Not seen: UDP (also HTTP/3), programs that ask a name server of their own, and connections inside
this PC.
"""

import contextlib
import errno
import ipaddress
import json
import os
import re
import select
import socket
import sys
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

from prohori.endpoint.sensors.channels import Channel
from prohori.endpoint.sensors.hub import ChannelState, RenderedEvent, SubscribeError
from prohori.endpoint.sensors.poller import ProcessInfo
from prohori.parsers.sysmon import base_name, split_user
from prohori.schema import Event, event_id

CONNECTION_CHANNEL = "connections"
NAME_CHANNEL = "names"
LOG_SOURCE = "linux-network"
CHANNELS = (
    Channel(CONNECTION_CHANNEL, "*", "which program connects to whom"),
    Channel(NAME_CHANNEL, "*", "names that were looked up"),
)

# ---------------------------------------------------------------------- the kernel's trace

#: Where the trace may be mounted.
TRACES = (Path("/sys/kernel/tracing"), Path("/sys/kernel/debug/tracing"))
INSTANCE = "prohori"
EVENT = "events/sock/inet_sock_set_state"
#: Begins to connect (closed -> asked), or was connected to (asked -> open).
FILTER = "protocol == 6 && ((oldstate == 7 && newstate == 2) || (oldstate == 3 && newstate == 1))"
BUFFER_KB = 1024
_LINE = re.compile(
    # A program chooses its own name, which stands first; "-1 [0]" in it is not the thread.
    r"^.*-(?P<thread>\d+)\s+\[\d+\][^\[\]]*?inet_sock_set_state: family=(?P<family>AF_INET6?) "
    r"protocol=\S+ sport=(?P<here_port>\d+) dport=(?P<port>\d+) saddr=(?P<here>\S+) "
    r"daddr=(?P<there>\S+) saddrv6=(?P<here6>\S+) daddrv6=(?P<there6>\S+) "
    r"oldstate=\S+ newstate=(?P<state>TCP_\w+)"
)
_LOST = re.compile(r"\[LOST (\d+) EVENTS\]")
MAX_EVENTS = 1000


def find_trace(traces: tuple[Path, ...] = TRACES) -> Path | None:
    for path in traces:
        with contextlib.suppress(OSError):
            if (path / EVENT).is_dir():
                return path
    return None


def switch_on(trace: Path) -> Path:
    """Make Prohori's own instance, or make sure of it. Raises ``OSError``."""
    own = trace / "instances" / INSTANCE
    own.mkdir(exist_ok=True)
    for name, text in (
        ("buffer_size_kb", str(BUFFER_KB)),
        (f"{EVENT}/filter", FILTER),
        (f"{EVENT}/enable", "1"),
    ):
        (own / name).write_text(text, encoding="ascii")
    return own


def switch_off(trace: Path) -> None:
    """Take the instance away again; the kernel does so at the next start in any case."""
    own = trace / "instances" / INSTANCE
    with contextlib.suppress(OSError):
        (own / EVENT / "enable").write_text("0", encoding="ascii")
    with contextlib.suppress(OSError):
        own.rmdir()


class Lines(Protocol):
    def read(self, timeout: float) -> bytes:
        """What was written since the last time; ``b""`` when nothing was."""

    def close(self) -> None:
        """Stop reading."""


class Pipe:  # pragma: no cover - Linux as root; live tests
    """The lines of the instance, each read once."""

    def __init__(self, own: Path) -> None:
        self.fd = os.open(own / "trace_pipe", os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))

    def read(self, timeout: float) -> bytes:
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return b""
        try:
            return os.read(self.fd, 256 * 1024)
        except (BlockingIOError, InterruptedError):
            return b""

    def close(self) -> None:
        os.close(self.fd)


def open_trace(traces: tuple[Path, ...] = TRACES) -> Lines:  # pragma: no cover - live tests
    trace = find_trace(traces)
    if trace is None:
        raise SubscribeError(ChannelState.MISSING, "this kernel's trace of connections is missing")
    own = trace / "instances" / INSTANCE
    if not own.is_dir():
        # The unit makes it. Without the unit (a service started by hand) it may be possible here.
        try:
            switch_on(trace)
        except OSError as error:
            raise _refused(error) from None
    try:
        lines = Pipe(own)
    except OSError as error:
        raise _refused(error) from None
    try:
        check_numbers(lines, touch_this_pc)
    except SubscribeError:
        lines.close()
        raise
    return lines


#: Nothing waits there, and it does not matter if something does.
OWN_PORT = 9


def touch_this_pc() -> int:  # pragma: no cover - live tests
    """Begin a connection inside this PC, and tell which thread did."""
    with socket.socket() as probe:
        probe.settimeout(1)
        with contextlib.suppress(OSError):
            probe.connect(("127.0.0.1", OWN_PORT))
    return threading.get_native_id()


def check_numbers(
    lines: Lines, touch: Callable[[], int], clock: Callable[[], float] = time.monotonic
) -> None:
    """Whether the kernel's numbers of programs are those this system uses. Inside another system
    (WSL, a container) they are not, and the wrong program would be named, or frozen."""
    own, until, text = touch(), clock() + 3, ""
    seen: list[int] = []
    while clock() < until and own not in seen:
        text += lines.read(0.2).decode("utf-8", "replace")
        matches = [m for m in map(_LINE.search, text.splitlines()) if m is not None]
        seen = [int(m["thread"]) for m in matches if int(m["port"]) == OWN_PORT]
        if seen and own not in seen:
            words = "this Linux runs inside another system, which numbers programs differently"
            raise SubscribeError(ChannelState.MISSING, words)
    if own not in seen:
        words = "the kernel's trace of connections stays empty"
        raise SubscribeError(ChannelState.MISSING, words)


def _refused(error: OSError) -> SubscribeError:
    denied = error.errno in {errno.EPERM, errno.EACCES, errno.EROFS}
    state = ChannelState.DENIED if denied else ChannelState.MISSING
    return SubscribeError(state, f"the kernel's trace of connections: {error.strerror}")


# ---------------------------------------------------------------------- which program


class Programs:
    """The program of a thread, remembered for a moment: a busy one connects many times a second."""

    KEPT_SECONDS = 2.0
    MOST = 500

    def __init__(
        self,
        read: Callable[[int], ProcessInfo | None],
        process_of: Callable[[int], int],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.read = read
        self.process_of = process_of
        self.clock = clock
        self._known: OrderedDict[int, tuple[float, int, ProcessInfo | None]] = OrderedDict()

    def of(self, thread: int) -> tuple[int, ProcessInfo | None]:
        now = self.clock()
        known = self._known.get(thread)
        if known is not None and now - known[0] < self.KEPT_SECONDS:
            return known[1], known[2]
        pid = self.process_of(thread)
        info = self.read(pid)
        self._known[thread] = now, pid, info
        self._known.move_to_end(thread)
        while len(self._known) > self.MOST:
            self._known.popitem(last=False)
        return pid, info


def process_of(thread: int, proc: Path = Path("/proc")) -> int:
    """The process a thread belongs to; the thread itself when it has ended."""
    try:
        text = (proc / str(thread) / "status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return thread
    found = re.search(r"^Tgid:\s+(\d+)", text, re.MULTILINE)
    return int(found.group(1)) if found else thread


# ---------------------------------------------------------------------- names


class Names:
    """Which name led to an address lately."""

    KEPT_SECONDS = 600.0
    MOST = 5000

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._by_address: OrderedDict[str, tuple[float, str]] = OrderedDict()
        #: Program and name that were told lately.
        self._told: OrderedDict[tuple[int, str], float] = OrderedDict()

    def note(self, name: str, addresses: list[str]) -> None:
        for address in addresses:
            self._by_address[address] = self.clock(), name
            self._by_address.move_to_end(address)
        while len(self._by_address) > self.MOST:
            self._by_address.popitem(last=False)

    def of(self, address: str) -> str:
        when, name = self._by_address.get(address, (0.0, ""))
        return name if name and self.clock() - when <= self.KEPT_SECONDS else ""

    def first(self, pid: int, name: str) -> bool:
        """Whether this program's use of the name was not told within the last minutes."""
        now, key = self.clock(), (pid, name)
        last = self._told.get(key)
        self._told[key] = now
        self._told.move_to_end(key)
        while len(self._told) > self.MOST:
            self._told.popitem(last=False)
        return last is None or now - last > self.KEPT_SECONDS


#: Types of answers that hold an address.
_ADDRESSES = {1: 4, 28: 16}
_NO_SUCH_NAME = 3


def read_answer(message: dict[str, Any]) -> tuple[str, list[str], bool] | None:
    """The name, its addresses and whether it does not exist, from one message of the resolver."""
    told = message.get("parameters")
    if not isinstance(told, dict) or not isinstance(told.get("question"), list):
        return None
    asked = next((q for q in told["question"] if isinstance(q, dict) and q.get("name")), None)
    if asked is None:
        return None
    name = str(asked["name"]).rstrip(".").lower()[:253]
    addresses = []
    for one in told.get("answer") or []:
        record = one.get("rr") if isinstance(one, dict) else None
        if not isinstance(record, dict) or not isinstance(record.get("key"), dict):
            continue
        raw = record.get("address")
        size = _ADDRESSES.get(record["key"].get("type"))
        if isinstance(raw, list) and len(raw) == size:
            with contextlib.suppress(ValueError, TypeError):
                addresses.append(str(ipaddress.ip_address(bytes(raw))))
    return name, addresses, told.get("rcode") == _NO_SUCH_NAME


# ---------------------------------------------------------------------- the two channels


class Connections:
    """The kernel's lines about connections, as rendered events."""

    def __init__(
        self,
        lines: Lines,
        programs: Programs,
        names: Names,
        *,
        now: Callable[[], datetime],
    ) -> None:
        self.lines = lines
        self.programs = programs
        self.names = names
        self.now = now
        self._rest = b""
        self._count = 0
        self._lost = 0

    def wait(self, timeout: float) -> list[RenderedEvent]:
        found: list[RenderedEvent] = []
        data = self.lines.read(timeout)
        while data and len(found) < MAX_EVENTS:
            *whole, self._rest = (self._rest + data).split(b"\n")
            for line in whole:
                found += self._rendered(line.decode("utf-8", "replace"))
            data = self.lines.read(0)
        return found

    def _rendered(self, line: str) -> Iterator[RenderedEvent]:
        lost = _LOST.search(line)
        if lost is not None:
            self._lost += int(lost.group(1))
            return
        match = _LINE.search(line)
        if match is None:
            return
        six = match["family"] == "AF_INET6"
        here = _address(match["here6"] if six else match["here"])
        there = _address(match["there6"] if six else match["there"])
        if there is None or ipaddress.ip_address(there).is_loopback:
            return
        facts: dict[str, Any] = {"seen": self.now().isoformat()}
        if match["state"] == "TCP_ESTABLISHED":  # somebody else began; the thread is anybody's
            facts |= {"from": there, "from_port": int(match["port"]), "to": here}
            facts |= {"port": int(match["here_port"])}
            yield self._event(facts)
            return
        pid, info = self.programs.of(int(match["thread"]))
        facts |= {"to": there, "port": int(match["port"]), "from": here}
        facts |= {"process": vars(info) if info is not None else {"pid": pid}}
        name = self.names.of(there)
        if name:
            facts["name"] = name
            if self.names.first(pid, name):
                yield self._event({**facts, "asked": True})
        yield self._event(facts)

    def _event(self, facts: dict[str, Any]) -> RenderedEvent:
        self._count += 1
        return RenderedEvent(CONNECTION_CHANNEL, self._count, json.dumps(facts))

    def take_lost(self) -> int:
        lost, self._lost = self._lost, 0
        return lost

    def close(self) -> None:
        self.lines.close()


def _address(text: str) -> str | None:
    try:
        address = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


RESOLVER = "/run/systemd/resolve/io.systemd.Resolve.Monitor"
SUBSCRIBE = b'{"method":"io.systemd.Resolve.Monitor.SubscribeQueryResults","more":true}\0'
MAX_MESSAGE = 1024 * 1024


class LookedUp:
    """The resolver's answers. Those with an address are only noted; names that do not exist are
    told, without a program."""

    def __init__(
        self,
        connection: Any,  # noqa: ANN401 - a socket, or a stand-in
        names: Names,
        *,
        now: Callable[[], datetime],
    ) -> None:
        self.connection = connection
        self.names = names
        self.now = now
        self._rest = b""
        self._count = 0
        self._missing: deque[str] = deque(maxlen=200)

    def wait(self, timeout: float) -> list[RenderedEvent]:
        self.connection.settimeout(timeout)
        try:
            data = self.connection.recv(65536)
        except (TimeoutError, BlockingIOError):
            return []
        if not data:
            msg = "systemd-resolved has ended"
            raise OSError(msg)
        *whole, self._rest = (self._rest + data).split(b"\0")
        if len(self._rest) > MAX_MESSAGE:
            self._rest = b""
        found = []
        for text in whole:
            try:
                message = json.loads(text)
            except ValueError:
                continue
            if isinstance(message, dict) and message.get("error"):
                msg = f"systemd-resolved refused: {str(message['error'])[:100]}"
                raise OSError(msg)
            answer = read_answer(message) if isinstance(message, dict) else None
            if answer is None:
                continue
            name, addresses, unknown = answer
            self.names.note(name, addresses)
            if unknown and name not in self._missing:
                self._missing.append(name)
                self._count += 1
                facts = {"seen": self.now().isoformat(), "name": name, "asked": True}
                facts["unknown"] = True
                found.append(RenderedEvent(NAME_CHANNEL, self._count, json.dumps(facts)))
        return found

    def close(self) -> None:
        self.connection.close()


def open_resolver(path: str = RESOLVER) -> Any:  # noqa: ANN401  # pragma: no cover - live tests
    family = getattr(socket, "AF_UNIX", None)
    if family is None or not os.path.exists(path):  # noqa: PTH110
        words = "systemd-resolved does not run here, or is older than version 252"
        raise SubscribeError(ChannelState.MISSING, words)
    connection = socket.socket(family, socket.SOCK_STREAM)
    try:
        connection.settimeout(5)
        connection.connect(path)
        connection.sendall(SUBSCRIBE)
    except OSError as error:
        connection.close()
        denied = isinstance(error, PermissionError)
        state = ChannelState.DENIED if denied else ChannelState.FAILED
        raise SubscribeError(state, f"systemd-resolved: {error.strerror}") from None
    return connection


def event_of(text: str, host: str) -> Event:
    """The event of one rendered message (``ValueError``, ``KeyError``, ``TypeError`` if none)."""
    data = json.loads(text)
    seen = datetime.fromisoformat(data["seen"])
    program = data.get("process")
    fields: dict[str, Any] = {
        "id": event_id(LOG_SOURCE, seen, text, NAME_CHANNEL if data.get("asked") else "tcp"),
        "timestamp": seen,
        "log_source": LOG_SOURCE,
        "host": host,
        "raw": text,
    }
    if program is not None:
        user, domain = split_user(program.get("user"))
        fields["user"] = {"name": user}
        fields["process"] = {
            "pid": program["pid"],
            "name": program.get("name") or base_name(program.get("executable")),
            "executable": program.get("executable"),
            "command_line": program.get("command_line"),
        }
        fields["extra"] = {"user_domain": domain} if domain else {}
    if data.get("asked"):
        fields["event"] = {"action": "dns.query", "category": "network", "outcome": "success"}
        fields["dns"] = {"question": str(data["name"])}
        if data.get("unknown"):  # as Windows' number for it, which the rules know
            fields["extra"] = {"query_status": "9003"}
        return Event.model_validate(fields)
    fields["event"] = {"action": "network.connection", "category": "network", "outcome": "success"}
    fields["destination"] = {"ip": data["to"], "port": data["port"], "domain": data.get("name")}
    if data.get("from"):
        fields["source"] = {"ip": data["from"]}
    initiated = "true" if program is not None else "false"
    fields["extra"] = {**fields.get("extra", {}), "transport": "tcp", "initiated": initiated}
    return Event.model_validate(fields)


def main(arguments: list[str]) -> int:
    """``on`` before the service starts, ``off`` after it ended; called by the unit as root."""
    trace = find_trace()
    if trace is None:
        return 0  # the service says so itself
    if arguments == ["off"]:
        switch_off(trace)
        return 0
    try:
        switch_on(trace)
    except OSError as error:
        print(f"prohori: the trace of connections: {error}", file=sys.stderr)  # noqa: T201
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main(sys.argv[1:]))
