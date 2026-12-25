# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Live events of a Linux PC for the sensor hub (step 77b, ADR-0148).

Five channels, all read as root and without changing a setting of the PC:

- **Program starts** come from the kernel's process connector, a netlink socket on which the kernel
  tells of every ``exec`` within a fraction of a millisecond. The message holds only the process id;
  name, command line and parent are read from ``/proc`` at once. A program that ends before that is
  missed. When the kernel has to drop messages it says so, and they are counted.
- **Sign-ins** (sshd, sudo and what PAM says) come from the systemd journal through
  ``journalctl --follow``, with the mapping of the ``journald`` parser. Any user can write to the
  journal under any name, so an entry counts only if the journal itself noted that it came from root
  or from the system's own ``sudo`` or ``su``: a forged "failed password" must not get an
  address blocked.
- **Documents** that are changed, renamed or deleted: :mod:`.linux_files`.
- **Connections** and **names** that were looked up: :mod:`.linux_network`.
"""

import contextlib
import errno
import json
import os
import select
import socket
import struct
import subprocess
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from prohori.endpoint.sensors import linux_files, linux_network
from prohori.endpoint.sensors.channels import Channel
from prohori.endpoint.sensors.hub import (
    ChannelState,
    RenderedEvent,
    SubscribeError,
    Subscription,
)
from prohori.endpoint.sensors.poller import ProcessInfo, created_event
from prohori.parsers.base import ParseError
from prohori.parsers.journald import JournaldParser
from prohori.schema import Event

PROCESS_CHANNEL = "process starts"
JOURNAL_CHANNEL = "journal"
LOG_SOURCE = "linux-proc"
JOURNALCTL = "/usr/bin/journalctl"
#: Programs whose entries are asked for; the parser reads what they say.
IDENTIFIERS = ("sshd", "sshd-session", "sudo", "su")
#: Programs that log with the rights of the user who called them.
TRUSTED_PROGRAMS = frozenset({"/usr/bin/sudo", "/usr/bin/su", "/usr/bin/sudo-rs", "/bin/su"})
_FIELDS = (
    "SYSLOG_IDENTIFIER",
    "_COMM",
    "SYSLOG_PID",
    "_PID",
    "_HOSTNAME",
    "MESSAGE",
    "_UID",
    "_EXE",
)

LINUX_CHANNELS = (
    Channel(PROCESS_CHANNEL, "*", "program starts as they happen"),
    Channel(JOURNAL_CHANNEL, "*", "sign-ins and use of sudo"),
    linux_files.CHANNEL,
    *linux_network.CHANNELS,
)

# ---------------------------------------------------------------------- the process connector

NETLINK_CONNECTOR = 11
CN_IDX_PROC = CN_VAL_PROC = 1
PROC_CN_MCAST_LISTEN = 1
PROC_EVENT_EXEC = 2
NLMSG_DONE = 3
SO_RCVBUFFORCE = 33
#: Room for some 50,000 starts between two looks.
RECEIVE_BUFFER = 8 * 1024 * 1024
#: How long journalctl may take to deliver what was written while the service was away.
CATCH_UP_SECONDS = 3.0
_NLMSG = struct.Struct("=IHHII")  # length, type, flags, sequence, port
_CN = struct.Struct("=IIIIHH")  # idx, val, sequence, ack, length, flags
_EVENT = struct.Struct("=IIQ")  # what, processor, nanoseconds since the PC started
_IDS = struct.Struct("=II")  # thread, process


def listen_message(port: int) -> bytes:
    """What tells the kernel that somebody listens."""
    body = struct.pack("=I", PROC_CN_MCAST_LISTEN)
    connector = _CN.pack(CN_IDX_PROC, CN_VAL_PROC, 0, 0, len(body), 0) + body
    header = _NLMSG.pack(_NLMSG.size + len(connector), NLMSG_DONE, 0, 0, port)
    return header + connector


def executed(data: bytes) -> list[int]:
    """The processes that started a program, from what one read of the socket returned."""
    found, offset = [], 0
    smallest = _NLMSG.size + _CN.size + _EVENT.size + _IDS.size
    while offset + _NLMSG.size <= len(data):
        length = _NLMSG.unpack_from(data, offset)[0]
        if length < _NLMSG.size or offset + length > len(data):
            break
        at = offset + _NLMSG.size
        if length >= smallest and _CN.unpack_from(data, at)[:2] == (CN_IDX_PROC, CN_VAL_PROC):
            at += _CN.size
            if _EVENT.unpack_from(data, at)[0] == PROC_EVENT_EXEC:
                found.append(int(_IDS.unpack_from(data, at + _EVENT.size)[1]))
        offset += (length + 3) & ~3
    return found


def read_process(pid: int) -> ProcessInfo | None:
    """A process as ``/proc`` shows it now; ``None`` when it has ended."""
    import psutil  # the endpoint extra

    try:
        process = psutil.Process(pid)
        with process.oneshot():
            command = process.cmdline()
            info = ProcessInfo(
                pid=pid,
                started=process.create_time(),
                name=process.name(),
                executable=process.exe() or None,
                command_line=" ".join(command) or None,
                parent=process.ppid(),
                user=process.username(),
            )
    except (psutil.Error, OSError):
        return None
    try:
        parent = psutil.Process(info.parent)
        names = {"parent_name": parent.name(), "parent_executable": parent.exe() or None}
    except (psutil.Error, OSError, ValueError):
        return info
    return ProcessInfo(**{**vars(info), **names})


class ProcessStarts:
    """The kernel's messages about started programs, as rendered events."""

    def __init__(
        self,
        connection: Any,  # noqa: ANN401 - a socket, or a stand-in
        *,
        read: Callable[[int], ProcessInfo | None] = read_process,
        now: Callable[[], datetime],
    ) -> None:
        self.connection = connection
        self.read = read
        self.now = now
        self._count = 0
        self._lost = 0

    def wait(self, timeout: float) -> list[RenderedEvent]:
        self.connection.settimeout(timeout)
        found: list[RenderedEvent] = []
        with contextlib.suppress(TimeoutError, BlockingIOError):
            while len(found) < 1000:
                try:
                    data, sender = self.connection.recvfrom(65536)
                except OSError as error:
                    if error.errno != errno.ENOBUFS:
                        raise
                    self._lost += 1  # the kernel does not say how many
                    continue
                self.connection.settimeout(0)
                if sender[0] == 0:  # only the kernel itself is believed
                    found.extend(self._rendered(pid) for pid in executed(data))
        return [event for event in found if event.xml]

    def _rendered(self, pid: int) -> RenderedEvent:
        info = self.read(pid)
        self._count += 1
        text = "" if info is None else json.dumps({"seen": self.now().isoformat(), **vars(info)})
        return RenderedEvent(PROCESS_CHANNEL, self._count, text)

    def take_lost(self) -> int:
        lost, self._lost = self._lost, 0
        return lost

    def close(self) -> None:
        self.connection.close()


def open_connector() -> Any:  # noqa: ANN401  # pragma: no cover - Linux as root; live tests
    """The socket the kernel tells of processes on."""
    family = getattr(socket, "AF_NETLINK", None)
    if family is None:
        raise SubscribeError(ChannelState.MISSING, "only Linux tells of program starts this way")
    connection: Any = socket.socket(family, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
    try:
        with contextlib.suppress(OSError):
            connection.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, RECEIVE_BUFFER)
        connection.bind((0, CN_IDX_PROC))
        connection.send(listen_message(connection.getsockname()[0]))
    except OSError as error:
        connection.close()
        denied = error.errno in {errno.EPERM, errno.EACCES}
        state = ChannelState.DENIED if denied else ChannelState.MISSING
        raise SubscribeError(state, f"the kernel's process events: {error.strerror}") from None
    return connection


# ---------------------------------------------------------------------- the journal


def journal_command(after: int | None) -> list[str]:
    """Follow the journal from just after a moment (in microseconds), or from now on."""
    start = ["--lines=0"] if after is None else [f"--since=@{after // 10**6}.{after % 10**6:06d}"]
    fields = "--output-fields=" + ",".join(_FIELDS)
    names = [f"--identifier={name}" for name in IDENTIFIERS]
    return [
        JOURNALCTL,
        "--follow",
        "--no-pager",
        "--quiet",
        "--output=json",
        fields,
        *start,
        *names,
    ]


def is_trusted(entry: Mapping[str, Any]) -> bool:
    """Whether the journal itself says that root, or the system's sudo, wrote the entry. Fields
    that begin with an underscore are set by the journal and cannot be forged."""
    return entry.get("_UID") == "0" or entry.get("_EXE") in TRUSTED_PROGRAMS


class JournalEntries:
    """Lines of ``journalctl --follow`` as rendered events, numbered by their time."""

    def __init__(
        self,
        read: Callable[[float], bytes | None],
        close: Callable[[], None],
        *,
        after: int | None,
    ) -> None:
        #: Bytes that arrived within so many seconds; ``b""``: none, ``None``: it has ended.
        self.read = read
        self._close = close
        self.after = after or 0
        self._last = self.after
        self._rest = b""
        self._patience = CATCH_UP_SECONDS if after is not None else 0.0

    def wait(self, timeout: float) -> list[RenderedEvent]:
        # What was missed since the last run has to come first, or newer events overtake it: an
        # empty answer tells the hub that nothing is left.
        data = self.read(max(timeout, self._patience))
        self._patience = 0.0
        if data is None:
            msg = "journalctl has ended"
            raise OSError(msg)
        *lines, self._rest = (self._rest + data).split(b"\n")
        found = []
        for line in lines:
            text = line.decode("utf-8", errors="replace")
            try:
                entry = json.loads(text)
                stamp = int(entry["__REALTIME_TIMESTAMP"])
            except (ValueError, KeyError, TypeError):
                continue
            if stamp <= self.after or not is_trusted(entry):
                continue  # read before the restart, or written by just anybody
            self._last = max(self._last + 1, stamp)
            found.append(RenderedEvent(JOURNAL_CHANNEL, self._last, text))
        return found

    def close(self) -> None:
        self._close()


def follow_journal(after: int | None) -> JournalEntries:  # pragma: no cover - live tests
    if not os.path.exists(JOURNALCTL):  # noqa: PTH110
        raise SubscribeError(ChannelState.MISSING, "journalctl is missing (no systemd?)")
    process = subprocess.Popen(  # noqa: S603 - a fixed program
        journal_command(after),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
    )
    assert process.stdout is not None  # noqa: S101 - asked for above
    output = process.stdout
    fd = output.fileno()

    def read(timeout: float) -> bytes | None:
        ready, _, _ = select.select([fd], [], [], timeout)
        return (os.read(fd, 1 << 20) or None) if ready else b""

    def close() -> None:
        process.kill()
        process.wait(timeout=5)
        output.close()

    return JournalEntries(read, close, after=after)


# ---------------------------------------------------------------------- for the hub


class LinuxEventSource:
    def __init__(
        self,
        now: Callable[[], datetime],
        started: Callable[[int, str | None], object] = lambda _pid, _program: None,
    ) -> None:
        self.now = now
        #: Told of each program that starts, before anything else: a blocked one is caged again.
        self.started = started
        self.names = linux_network.Names()

    def _read_new(self, pid: int) -> ProcessInfo | None:
        info = read_process(pid)
        if info is not None:
            self.started(pid, info.executable)
        return info

    def subscribe(self, channel: Channel, after: int | None) -> tuple[Subscription, str | None]:
        if channel.name == PROCESS_CHANNEL:
            return ProcessStarts(open_connector(), read=self._read_new, now=self.now), None
        if channel.name == linux_files.FILE_CHANNEL:
            documents = linux_files.open_documents(self.now, read_process)
            return documents, documents.note
        if channel.name == linux_network.CONNECTION_CHANNEL:
            programs = linux_network.Programs(read_process, linux_network.process_of)
            lines = linux_network.open_trace()
            return linux_network.Connections(lines, programs, self.names, now=self.now), None
        if channel.name == linux_network.NAME_CHANNEL:
            resolver = linux_network.open_resolver()
            return linux_network.LookedUp(resolver, self.names, now=self.now), None
        return follow_journal(after), None


class LinuxEventParser:
    """Reads what the channels deliver."""

    def __init__(self, host: str | None = None) -> None:
        self.host = (host or socket.gethostname()).lower()
        self.journal = JournaldParser()

    def parse_rendered(self, text: str, source: str) -> Event | None:
        if source.startswith(PROCESS_CHANNEL + ":"):
            try:
                data = json.loads(text)
                seen = datetime.fromisoformat(data.pop("seen"))
                return created_event(ProcessInfo(**data), seen, self.host, LOG_SOURCE)
            except (ValueError, KeyError, TypeError) as error:
                msg = f"not a process: {type(error).__name__}"
                raise ParseError(msg) from None
        if source.startswith(linux_files.FILE_CHANNEL + ":"):
            try:
                return linux_files.event_of(text, self.host)
            except (ValueError, KeyError, TypeError) as error:
                msg = f"not a file change: {type(error).__name__}"
                raise ParseError(msg) from None
        network = (linux_network.CONNECTION_CHANNEL + ":", linux_network.NAME_CHANNEL + ":")
        if source.startswith(network):
            try:
                return linux_network.event_of(text, self.host)
            except (ValueError, KeyError, TypeError) as error:
                msg = f"not a connection: {type(error).__name__}"
                raise ParseError(msg) from None
        return self.journal.parse_line(text, 0, source)
