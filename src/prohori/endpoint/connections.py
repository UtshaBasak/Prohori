# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which programs are connected to whom, and which wait to be called (step 86b, ADR-0168).

Windows' and Linux' own list of connections, read once; nothing is sent. The list says the number of
the process; its program can only be named when it still runs and may be looked at.
"""

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field

#: Set by the tests' autouse fixture: no test may read this PC (R8).
READ_BLOCKED = False


@dataclass(frozen=True)
class Row:
    """One line of the system's list."""

    pid: int
    program: str
    port: int
    #: Where it waits, or this PC's side of the connection.
    here: str
    #: The other side; empty for one that waits.
    there: str = ""
    there_port: int = 0

    @property
    def waits(self) -> bool:
        return not self.there


@dataclass
class Program:
    """What one program does in the network."""

    program: str
    pids: set[int] = field(default_factory=set)
    #: Ports that others can reach, and those only this PC can.
    open_ports: set[int] = field(default_factory=set)
    own_ports: set[int] = field(default_factory=set)
    #: Address and port on the other side.
    peers: set[tuple[str, int]] = field(default_factory=set)


def only_here(address: str) -> bool:
    """Whether an address can be reached from this PC alone."""
    try:
        return ipaddress.ip_address(address.partition("%")[0]).is_loopback
    except ValueError:
        return False


def by_program(rows: Iterable[Row]) -> list[Program]:
    found: dict[str, Program] = {}
    for row in rows:
        entry = found.setdefault(row.program.casefold(), Program(row.program))
        entry.pids.add(row.pid)
        if row.waits:
            (entry.own_ports if only_here(row.here) else entry.open_ports).add(row.port)
        elif not only_here(row.there):
            entry.peers.add((row.there, row.there_port))
    return sorted(found.values(), key=lambda p: p.program.casefold())


def read() -> list[Row]:
    """The connections and the waiting programs now. Raises ``OSError`` when refused."""
    if READ_BLOCKED:
        msg = "tests must not read this PC; pass made-up rows"
        raise AssertionError(msg)
    import psutil

    try:
        listed = psutil.net_connections("tcp")
    except psutil.Error as error:
        raise PermissionError(str(error)) from None
    names: dict[int, str] = {}
    rows = []
    for entry in listed:
        if entry.status not in {psutil.CONN_LISTEN, psutil.CONN_ESTABLISHED} or not entry.laddr:
            continue
        pid = entry.pid or 0
        if pid not in names:
            names[pid] = _program(pid)
        there = entry.raddr or None
        rows.append(
            Row(
                pid,
                names[pid],
                entry.laddr.port,
                entry.laddr.ip,
                there.ip if there else "",
                there.port if there else 0,
            )
        )
    return rows


def _program(pid: int) -> str:
    import psutil

    if pid == 0:
        return ""
    try:
        process = psutil.Process(pid)
        name = process.name()
        try:
            return process.exe() or name
        except psutil.Error:
            return name
    except psutil.Error:
        return ""
