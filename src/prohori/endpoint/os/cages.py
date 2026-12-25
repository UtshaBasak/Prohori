# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Blocking the network for one program on Linux (step 92b, ADR-0183).

Linux' firewall does not know programs, but it knows control groups: folders below
``/sys/fs/cgroup`` in which the kernel keeps processes, with everything they start. So the program's
processes are put into a group of their own, a *cage*, and the firewall drops what comes from it.

- **The cage's name follows from the program's path,** so nothing has to be remembered: a program
  that is started while its cage exists is put into it (:meth:`Cages.hold`), also after a restart of
  the service.
- **A connection belongs to the group in which it was opened.** Those that were open before the
  block are therefore ended (``ss --kill``), where the kernel can do that.
- **Undone,** the processes go back to where they were, or to the topmost group when that is gone.
"""

import contextlib
import hashlib
import re
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from prohori.endpoint.os.base import NotPermittedError, OSActionError

#: Where distributions keep it.
SS = ("/usr/bin/ss", "/usr/sbin/ss")
PREFIX = "prohori-"
#: Programs in which many others run, those of the system among them.
SHARED = re.compile(
    r"^/(?:usr/)?(?:local/)?s?bin/"
    r"(?:python[\d.]*|perl[\d.]*|ruby[\d.]*|node|nodejs|php[\d.]*|(?:ba|da|z|k|fi|tc)?sh|busybox"
    r"|env|java|systemd[\w-]*|dbus-[\w-]+|sudo|su"
    r"|dnsmasq|unbound|named|stubby|dnscrypt-proxy|pihole-ftl)$",
    re.IGNORECASE,
)
MAX_CONNECTIONS = 500


def cage_of(program: str) -> str:
    return PREFIX + hashlib.sha256(program.encode()).hexdigest()[:16]


class Cages:
    def __init__(
        self,
        run: Callable[[list[str]], Any],
        processes: Callable[[], Iterable[tuple[int, str]]],
        connections: Callable[[int], Iterable[tuple[str, int, str, int]]],
        own: Callable[[], frozenset[int]],
        root: Path = Path("/"),
    ) -> None:
        self.run = run
        #: Every process and its program.
        self.processes = processes
        #: The open connections of a process: address and port here, address and port there.
        self.connections = connections
        self.own = own
        self.groups = root / "sys/fs/cgroup"
        self.proc = root / "proc"
        self._before: dict[int, str] = {}

    def make(self, program: str) -> str:
        """Put every process of ``program`` into its cage, and tell the cage's name. Raises
        :class:`OSActionError` when this PC cannot do that."""
        if SHARED.match(program):
            msg = f"many programs of Linux run in {program}; freeze this one instead"
            raise NotPermittedError(msg)
        if not (self.groups / "cgroup.controllers").is_file():
            msg = "this PC does not keep programs in groups (cgroup v2); freeze it instead"
            raise OSActionError(msg)
        name = cage_of(program)
        try:
            (self.groups / name).mkdir(exist_ok=True)
        except OSError as error:
            msg = f"no group for {program} could be made: {error.strerror}"
            raise OSActionError(msg) from None
        return name

    def fill(self, program: str) -> int:
        """Move what runs already, once the firewall drops what the cage sends; then end what was
        open before. Returns how many processes were moved."""
        inside = 0
        for pid, runs in list(self.processes()):
            if runs == program and self._move_in(pid, cage_of(program)):
                inside += 1
                self._end_connections(pid)
        return inside

    def hold(self, pid: int, program: str | None) -> bool:
        """Put a program that just started into its cage, if it has one."""
        if not program or not (self.groups / cage_of(program)).is_dir():
            return False
        return self._move_in(pid, cage_of(program))

    def open(self, program_or_cage: str) -> None:
        """Let everything in the cage go back, and take the cage away."""
        name = program_or_cage if program_or_cage.startswith(PREFIX) else cage_of(program_or_cage)
        cage = self.groups / name
        for _ in range(5):  # a program may start others meanwhile
            pids = self._members(cage)
            if not pids:
                break
            for pid in pids:
                self._move_back(pid)
        with contextlib.suppress(OSError):
            cage.rmdir()

    def cages(self) -> list[str]:
        try:
            return sorted(p.name for p in self.groups.iterdir() if p.name.startswith(PREFIX))
        except OSError:
            return []

    # ------------------------------------------------------------------ one process

    def _members(self, cage: Path) -> list[int]:
        try:
            text = (cage / "cgroup.procs").read_text(encoding="ascii")
        except OSError:
            return []
        return [int(line) for line in text.split() if line.isdigit() and line != "0"]

    def _group_of(self, pid: int) -> str:
        """Where a process is now: ``/user.slice/...``."""
        try:
            text = (self.proc / str(pid) / "cgroup").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        return next((x[3:].strip() for x in text.splitlines() if x.startswith("0::/")), "")

    def _move_in(self, pid: int, name: str) -> bool:
        if pid <= 2 or pid in self.own():
            return False
        before = self._group_of(pid)
        if before.startswith(f"/{name}"):
            return True
        if not self._write(self.groups / name, pid):
            return False
        self._before[pid] = before
        return True

    def _move_back(self, pid: int) -> None:
        before = self._before.pop(pid, "")
        safe = before.startswith("/") and ".." not in before.split("/")
        places = [self.groups / before.lstrip("/")] if safe and len(before) > 1 else []
        for place in (*places, self.groups):
            if place.is_dir() and self._write(place, pid):
                return

    @staticmethod
    def _write(group: Path, pid: int) -> bool:
        try:
            (group / "cgroup.procs").write_text(str(pid), encoding="ascii")
        except OSError:
            return False  # it ended, or the group takes no processes
        return True

    def _end_connections(self, pid: int) -> None:
        for here, port, there, there_port in list(self.connections(pid))[:MAX_CONNECTIONS]:
            ends = ["src", _end(here, port), "dst", _end(there, there_port)]
            for ss in SS:
                with contextlib.suppress(OSError):
                    self.run([ss, "--kill", "--tcp", "--udp", "--no-header", "--numeric", *ends])
                    break


def _end(address: str, port: int) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def rule_text(
    table: str, chain: str, priority: int, cage: str, comment: str, *, outbound: bool
) -> str:
    """The firewall's commands for one cage, in its own language: its JSON does not know groups.
    Every part is checked, so that none can become a command."""
    if not re.fullmatch(PREFIX + r"[0-9a-f]{16}", cage) or not re.fullmatch(
        r"[\w .:+|-]+", comment
    ):
        msg = f"{comment!r} cannot be the name of a rule"
        raise OSActionError(msg)
    interface = "oifname" if outbound else "iifname"
    return (
        f"add table inet {table}\n"
        f"add chain inet {table} {chain} "
        f"{{ type filter hook {chain} priority {priority}; policy accept; }}\n"
        f'add rule inet {table} {chain} socket cgroupv2 level 1 "{cage}" {interface} != "lo" '
        f'drop comment "{comment}"\n'
    )
