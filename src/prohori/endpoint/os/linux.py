# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``LinuxOS``: the real Linux backend of :class:`~prohori.endpoint.os.base.OperatingSystem`.

It acts on the PC it runs on, so **tests never use it on a real PC** (R8): the unit tests block it
with an autouse fixture and give it a made-up ``/proc``, ``/sys`` and ``nft``; the live tests run
only on disposable GitHub Ubuntu runners.

What it uses, all without a shell:

- **Processes:** ``psutil``. A process is frozen with ``SIGSTOP`` and goes on with ``SIGCONT``. The
  first two processes and the kernel's own threads are never touched.
- **Firewall:** ``nft`` with JSON on its standard input, so a value can never become a command. All
  rules lie in one table, ``inet prohori``; ``nft delete table inet prohori`` takes everything back.
  Linux' firewall cannot name a program, so a blocked one gets a group of its own (:mod:`.cages`).
- **Files:** Prohori acts as root in folders that belong to users, who can swap a folder for a link
  at any moment. So each folder on the way is opened from the one before, never through a link, and
  the file is moved relative to the opened folder. There is no moment between a check and the act.
- **Screen:** ``loginctl lock-sessions``.
- **There is no registry:** reading gives nothing, changing is refused.
"""

import contextlib
import errno
import hashlib
import ipaddress
import json
import os
import re
import shlex
import stat
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from prohori.endpoint.os.base import (
    FIREWALL_GROUP,
    Device,
    Direction,
    FirewallRule,
    NotPermittedError,
    OSActionError,
    PathError,
    Priority,
    ProcessRef,
    RegistryData,
)
from prohori.endpoint.os.cages import Cages, cage_of, rule_text
from prohori.endpoint.os.local import (
    COMMAND_TIMEOUT,
    Completed,
    LocalOS,
    RealMachineBlockedError,
)
from prohori.endpoint.os.packages import Packages
from prohori.endpoint.plainly import blocks, read_plain

#: Set by the unit tests' autouse fixture, as in :mod:`prohori.endpoint.os.windows`.
REAL_MACHINE_BLOCKED = False

#: Full paths, so a program planted earlier on ``PATH`` is never run with Prohori's rights.
NFT = "/usr/sbin/nft"
LOGINCTL = "/usr/bin/loginctl"

FAMILY = "inet"
TABLE = "prohori"
#: Before the usual filters (0). A drop is final in every table, so the order only saves work.
CHAIN_PRIORITY = -10
#: The longest comment nftables keeps for a rule.
MAX_COMMENT = 128
#: A rule in the table whose comment cannot be read counts as long expired.
UNKNOWN_EXPIRY = datetime(1970, 1, 1, tzinfo=UTC)
#: Where a file's right to run is kept while running it is denied.
MODE_ATTRIBUTE = "user.prohori.execute"
#: ``init`` and the kernel's thread that starts all others.
FIRST_PROCESSES = frozenset({1, 2})

_NICE = {
    Priority.IDLE: 19,
    Priority.BELOW_NORMAL: 10,
    Priority.NORMAL: 0,
    Priority.ABOVE_NORMAL: -5,
    Priority.HIGH: -10,
}
_CHAINS = {Direction.OUTBOUND: "output", Direction.INBOUND: "input"}
_BLOCK = 1 << 20


class Runner(Protocol):
    def __call__(self, args: list[str], *, stdin: str | None = None) -> Completed:
        """Run ``args`` (a program and its arguments, no shell) with ``stdin``."""


def run_command(args: list[str], *, stdin: str | None = None) -> Completed:
    """Run a program with an argument list (never a shell) and capture its output."""
    try:
        done = subprocess.run(  # noqa: S603 - fixed executables, argument list
            args,
            input=stdin if stdin is not None else "",
            env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=COMMAND_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        msg = f"{Path(args[0]).name} did not answer within {COMMAND_TIMEOUT:g} s"
        raise OSActionError(msg) from None
    return Completed(done.returncode, done.stdout, done.stderr)


# ---------------------------------------------------------------------- the firewall's JSON


def _elements(addresses: str) -> dict[int, list[Any]]:
    """Addresses, networks and ranges, separated by commas, as nftables' JSON, by IP version."""
    found: dict[int, list[Any]] = {4: [], 6: []}
    for part in filter(None, (p.strip() for p in addresses.split(","))):
        try:
            if "-" in part:
                first, last = (ipaddress.ip_address(p.strip()) for p in part.split("-", 1))
                if first.version != last.version:
                    raise ValueError(part)
                found[first.version].append({"range": [str(first), str(last)]})
            elif "/" in part:
                net = ipaddress.ip_network(part, strict=False)
                prefix = {"addr": str(net.network_address), "len": net.prefixlen}
                found[net.version].append({"prefix": prefix})
            else:
                address = ipaddress.ip_address(part)
                found[address.version].append(str(address))
        except ValueError:
            msg = f"{part!r} is not an address, a network or a range"
            raise OSActionError(msg) from None
    return found


def rule_commands(rule: FirewallRule) -> list[dict[str, Any]]:
    """The commands that add ``rule``: Prohori's table and chains if they are missing, and one drop
    for each IP version. The loopback network is always left out."""
    comment = f"{rule.name}|{rule.expires.isoformat()}"
    if "|" in rule.name or len(comment.encode()) > MAX_COMMENT:
        msg = f"{rule.name!r} cannot be the name of a rule"
        raise OSActionError(msg)
    commands: list[dict[str, Any]] = [{"add": {"table": {"family": FAMILY, "name": TABLE}}}]
    commands += [
        {
            "add": {
                "chain": {
                    "family": FAMILY,
                    "table": TABLE,
                    "name": name,
                    "type": "filter",
                    "hook": name,
                    "prio": CHAIN_PRIORITY,
                    "policy": "accept",
                }
            }
        }
        for name in _CHAINS.values()
    ]
    out = rule.direction is Direction.OUTBOUND
    for version, elements in _elements(rule.remote_address or "").items():
        if not elements:
            continue
        payload = {
            "protocol": "ip" if version == 4 else "ip6",
            "field": "daddr" if out else "saddr",
        }
        not_loopback = {
            "op": "!=",
            "left": {"meta": {"key": "oifname" if out else "iifname"}},
            "right": "lo",
        }
        address = {"op": "==", "left": {"payload": payload}, "right": {"set": elements}}
        commands.append(
            {
                "add": {
                    "rule": {
                        "family": FAMILY,
                        "table": TABLE,
                        "chain": _CHAINS[rule.direction],
                        "comment": comment,
                        "expr": [{"match": not_loopback}, {"match": address}, {"drop": None}],
                    }
                }
            }
        )
    return commands


def _addresses(expressions: list[Any]) -> list[str]:
    """The addresses a listed rule names, in the form :func:`_elements` reads."""
    found: list[str] = []
    for item in expressions:
        match = item.get("match") if isinstance(item, dict) else None
        if not match or "payload" not in match.get("left", {}):
            continue
        right = match.get("right")
        values = right["set"] if isinstance(right, dict) and "set" in right else [right]
        for value in values:
            if isinstance(value, str):
                found.append(value)
            elif "prefix" in value:
                found.append(f"{value['prefix']['addr']}/{value['prefix']['len']}")
            elif "range" in value:
                found.append("-".join(value["range"]))
    return found


def parse_rules(listing: Mapping[str, Any]) -> list[tuple[FirewallRule, list[tuple[str, int]]]]:
    """Prohori's rules as ``nft -j list table`` tells them, with (chain, handle) of each part. The
    program of a rule is told by the name of its cage."""
    addresses: dict[str, list[str]] = {}
    handles: dict[str, list[tuple[str, int]]] = {}
    facts: dict[str, tuple[Direction, datetime]] = {}
    cages: dict[str, str | None] = {}
    for item in listing.get("nftables", []):
        rule = item.get("rule")
        if not rule or rule.get("table") != TABLE:
            continue
        name, _, rest = str(rule.get("comment") or "").partition("|")
        expiry, _, cage = rest.partition("|")
        cages[name] = cage or None
        try:
            expires = datetime.fromisoformat(expiry)
            if expires.tzinfo is None:
                expires = UNKNOWN_EXPIRY
        except ValueError:
            expires = UNKNOWN_EXPIRY
        out = rule.get("chain") == _CHAINS[Direction.OUTBOUND]
        facts[name] = (Direction.OUTBOUND if out else Direction.INBOUND, expires)
        addresses.setdefault(name, []).extend(_addresses(rule.get("expr", [])))
        handles.setdefault(name, []).append((str(rule.get("chain")), int(rule["handle"])))
    return [
        (
            FirewallRule(
                name,
                facts[name][0],
                facts[name][1],
                cages[name],
                ",".join(addresses[name]) or None,
            ),
            handles[name],
        )
        for name in sorted(facts)
    ]


# ---------------------------------------------------------------------- files, without links

#: ``os`` with the parts Windows' has not, so that this module can be read and tested there too.
posix: Any = os


def _refused(path: str, error: OSError) -> OSActionError:
    if isinstance(error, FileNotFoundError):
        return PathError(f"no file {path}")
    if error.errno in {errno.ELOOP, errno.ENOTDIR, errno.EMLINK}:
        return NotPermittedError(f"{path} leads through a link; Prohori does not follow it")
    if isinstance(error, PermissionError):
        return NotPermittedError(f"{path}: {error.strerror}")
    return OSActionError(f"{path}: {error.strerror}")


@contextlib.contextmanager
def _parent(path: str, *, create: bool = False) -> Iterator[tuple[int, str]]:
    """The opened folder of ``path`` and the file's name in it. Every folder is opened from the one
    before it, and a link among them ends the walk."""
    if not path.startswith("/") or ".." in path.split("/"):
        msg = f"{path} is not a full path"
        raise PathError(msg)
    *folders, name = [p for p in path.split("/") if p and p != "."] or [""]
    if not name:
        msg = f"{path} names no file"
        raise PathError(msg)
    flags = os.O_RDONLY | posix.O_DIRECTORY | posix.O_NOFOLLOW | posix.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for folder in folders:
            if create:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(folder, 0o755, dir_fd=fd)
            inner = os.open(folder, flags, dir_fd=fd)
            os.close(fd)
            fd = inner
        yield fd, name
    except OSError as error:
        raise _refused(path, error) from None
    finally:
        os.close(fd)


#: For readers that must not be led away by a link in somebody's home folder.
parent_folder = _parent


def _open_plain(name: str, folder: int, path: str) -> int:
    """Open a plain file for reading: no link, no device, and no second name elsewhere."""
    fd = os.open(
        name, os.O_RDONLY | posix.O_NOFOLLOW | posix.O_NONBLOCK | posix.O_CLOEXEC, dir_fd=folder
    )
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        os.close(fd)
        msg = f"{path} is not a plain file with a single name"
        raise NotPermittedError(msg)
    return fd


def _copy_open(source: int, folder: int, name: str) -> None:
    """Write an opened file's content into a new file ``name`` in ``folder``, with its owner,
    times and rights (never the right to run as somebody else)."""
    info = os.fstat(source)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | posix.O_NOFOLLOW | posix.O_CLOEXEC
    target = os.open(name, flags, 0o600, dir_fd=folder)
    try:
        while block := os.read(source, _BLOCK):
            view = memoryview(block)
            while view:
                view = view[os.write(target, view) :]
        with contextlib.suppress(PermissionError):  # only root may give a file away
            posix.fchown(target, info.st_uid, info.st_gid)
        posix.fchmod(target, info.st_mode & 0o777)
        os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(name, dir_fd=folder)
        raise
    finally:
        os.close(target)


# ---------------------------------------------------------------------- devices and network


def _text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip() or None
    except OSError:
        return None


def _route_address(hexadecimal: str) -> str:
    """An IPv4 address as ``/proc/net/route`` writes it: four bytes, the last one first."""
    return str(ipaddress.IPv4Address(bytes.fromhex(hexadecimal)[::-1]))


_NAMESERVER = re.compile(r"^\s*nameserver\s+(\S+)", re.MULTILINE)


SYSTEMCTL = "/usr/bin/systemctl"


class LinuxOS(LocalOS):
    """The PC Prohori runs on. Every argument exists so the unit tests can replace the part that
    would reach the real machine; leave them out to use the real one."""

    system = "Linux"
    # The start is told in ticks since the PC started, and the time of that moment can move by a
    # second when the clock is corrected. A process id comes back only after millions of others.
    start_slack = timedelta(seconds=2)

    def __init__(
        self,
        *,
        runner: Runner | None = None,
        processes: Any = None,  # noqa: ANN401 - psutil, or a stand-in
        root: Path | None = None,
        lock: Callable[[], None] | None = None,
    ) -> None:
        real = [
            name
            for name, value in (("runner", runner), ("processes", processes), ("root", root))
            if value is None
        ]
        if real and REAL_MACHINE_BLOCKED:
            msg = f"tests may not use the real Linux backend ({', '.join(real)})"
            raise RealMachineBlockedError(msg)
        self._run: Runner = runner or run_command
        self._ps = processes
        #: Where ``/proc``, ``/sys`` and ``/etc`` are read.
        self._root = root or Path("/")
        self._lock = lock
        self._packages = Packages(self._root, self._rpm)
        self.cages = Cages(
            self._run,
            lambda: [(p.pid, p.executable or "") for p in self.processes()],
            self._open_connections,
            lambda: frozenset({os.getpid(), os.getppid()}),
            self._root,
        )

    def _open_connections(self, pid: int) -> list[tuple[str, int, str, int]]:
        try:
            listed = self.ps.Process(pid).net_connections("inet")
        except (self.ps.NoSuchProcess, self.ps.AccessDenied, self.ps.ZombieProcess):
            return []
        return [(c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port) for c in listed if c.raddr]

    def _rpm(self) -> str:
        """Every file of every package, on distributions with rpm."""
        try:
            done = self._run(["/usr/bin/rpm", "-qal"])
        except OSError:
            return ""
        return done.stdout if done.returncode == 0 else ""

    @property
    def packages(self) -> Packages:
        return self._packages

    # ------------------------------------------------------------------ processes

    def priority_from(self, value: int) -> Priority:
        """The nearest priority at or above a "nice" value (19: idle, -20: first)."""
        for priority in (Priority.HIGH, Priority.ABOVE_NORMAL, Priority.NORMAL):
            if value <= _NICE[priority]:
                return priority
        return Priority.BELOW_NORMAL if value <= _NICE[Priority.BELOW_NORMAL] else Priority.IDLE

    def priority_value(self, priority: Priority) -> int:
        return _NICE[priority]

    def join_command(self, arguments: list[str]) -> str:
        return shlex.join(arguments)

    def _act(self, ref: ProcessRef, act: Callable[[Any], None]) -> None:
        if ref.pid in FIRST_PROCESSES or self._kernel_thread(ref.pid):
            msg = f"process {ref.pid} belongs to Linux itself; Prohori never acts on it"
            raise NotPermittedError(msg)
        super()._act(ref, act)

    def _kernel_thread(self, pid: int) -> bool:
        """Whether ``pid`` is a thread of the kernel: they are all started by process 2."""
        try:
            parent = self.ps.Process(pid).ppid()
            return bool(parent == 2 and self.ps.Process(2).name() == "kthreadd")
        except (self.ps.NoSuchProcess, self.ps.AccessDenied, self.ps.ZombieProcess):
            return False  # what follows tells why

    # ------------------------------------------------------------------ firewall

    def _nft(self, *arguments: str, commands: list[dict[str, Any]] | None = None) -> str:
        stdin = json.dumps({"nftables": commands}) if commands is not None else None
        try:
            done = self._run([NFT, "-j", *arguments], stdin=stdin)
        except FileNotFoundError:
            msg = "nftables is not installed (the package is called nftables)"
            raise OSActionError(msg) from None
        if done.returncode == 0:
            return done.stdout
        message = " ".join((done.stderr or done.stdout).split())[:500] or "nft failed"
        if "No such file or directory" in message:
            raise PathError(message)
        if "not permitted" in message or "ermission denied" in message:
            raise NotPermittedError(message)
        raise OSActionError(message)

    def _listed(self) -> list[tuple[FirewallRule, list[tuple[str, int]]]]:
        try:
            text = self._nft("list", "table", FAMILY, TABLE)
        except (PathError, FileNotFoundError):  # no table or no nft: Prohori has no rules
            return []
        return parse_rules(json.loads(text)) if text.strip() else []

    def firewall_rules(self, group: str = FIREWALL_GROUP) -> list[FirewallRule]:
        return [rule for rule, _ in self._listed()] if group == FIREWALL_GROUP else []

    def add_firewall_rule(self, rule: FirewallRule) -> None:
        if rule.group != FIREWALL_GROUP:
            msg = f"Prohori only adds rules in the {FIREWALL_GROUP!r} group"
            raise NotPermittedError(msg)
        if rule.expires <= self.now():
            msg = "a firewall rule must expire in the future"
            raise NotPermittedError(msg)
        if rule.program is not None:
            self._block_program(rule, rule.program)
            return
        if rule.remote_address is None:
            msg = "a rule must name a remote address"
            raise NotPermittedError(msg)
        commands = rule_commands(rule)
        if any(found.name == rule.name for found, _ in self._listed()):
            msg = f"a firewall rule named {rule.name!r} exists"
            raise NotPermittedError(msg)
        self._nft("-f", "-", commands=commands)

    def _block_program(self, rule: FirewallRule, program: str) -> None:
        if rule.remote_address is not None:
            msg = "on Linux a program is cut off from every address, not from one"
            raise NotPermittedError(msg)
        comment = f"{rule.name}|{rule.expires.isoformat()}|{cage_of(program)}"
        if rule.name.count("|") or len(comment.encode()) > MAX_COMMENT:
            msg = f"{rule.name!r} cannot be the name of a rule"
            raise OSActionError(msg)
        if any(found.name == rule.name for found, _ in self._listed()):
            msg = f"a firewall rule named {rule.name!r} exists"
            raise NotPermittedError(msg)
        cage = self.cages.make(program)
        chain, out = _CHAINS[rule.direction], rule.direction is Direction.OUTBOUND
        text = rule_text(TABLE, chain, CHAIN_PRIORITY, cage, comment, outbound=out)
        try:
            self._nft_text(text)
        except OSActionError:
            self._open_empty_cages()
            raise
        self.cages.fill(program)

    def _nft_text(self, commands: str) -> None:
        try:
            done = self._run([NFT, "-f", "-"], stdin=commands)
        except FileNotFoundError:
            msg = "nftables is not installed (the package is called nftables)"
            raise OSActionError(msg) from None
        if done.returncode != 0:
            words = " ".join((done.stderr or done.stdout).split())[:500] or "nft failed"
            if "No such file" in words or "syntax error" in words:
                msg = "the firewall of this kernel cannot tell one program apart; freeze it instead"
                raise OSActionError(msg)
            raise OSActionError(words)

    def _open_empty_cages(self) -> None:
        """Let go of every program that no rule names any more."""
        used = {rule.program for rule, _ in self._listed()}
        for cage in self.cages.cages():
            if cage not in used:
                self.cages.open(cage)

    def remove_firewall_rule(self, name: str) -> None:
        self._remove_rule(name)
        self._open_empty_cages()

    def _remove_rule(self, name: str) -> None:
        listed = self._listed()
        handles = next((found for rule, found in listed if rule.name == name), None)
        if handles is None:
            return
        commands: list[dict[str, Any]]
        if len(listed) == 1:  # the last one: leave nothing behind
            commands = [{"delete": {"table": {"family": FAMILY, "name": TABLE}}}]
        else:
            commands = [
                {
                    "delete": {
                        "rule": {"family": FAMILY, "table": TABLE, "chain": chain, "handle": handle}
                    }
                }
                for chain, handle in handles
            ]
        self._nft("-f", "-", commands=commands)

    # ------------------------------------------------------------------ files

    def move_file(self, source: str, destination: str) -> None:
        with _parent(source) as (from_folder, from_name):
            opened = _open_plain(from_name, from_folder, source)
            try:
                with _parent(destination, create=True) as (to_folder, to_name):
                    self._move(opened, from_folder, from_name, to_folder, to_name, destination)
            finally:
                os.close(opened)

    @staticmethod
    def _move(
        opened: int,
        from_folder: int,
        from_name: str,
        to_folder: int,
        to_name: str,
        destination: str,
    ) -> None:
        # A new file is always written and the old one removed: a rename would move whatever
        # carries the name at that moment, and it replaces a file that is there.
        try:
            _copy_open(opened, to_folder, to_name)
        except FileExistsError:
            msg = f"{destination} exists"
            raise PathError(msg) from None
        now, then = os.stat(from_name, dir_fd=from_folder, follow_symlinks=False), os.fstat(opened)
        if (now.st_dev, now.st_ino) != (then.st_dev, then.st_ino):
            os.unlink(to_name, dir_fd=to_folder)
            msg = "the file was replaced while Prohori moved it"
            raise NotPermittedError(msg)
        os.unlink(from_name, dir_fd=from_folder)

    def copy_file(self, source: str, destination: str) -> None:
        with _parent(source) as (from_folder, from_name):
            opened = _open_plain(from_name, from_folder, source)
            try:
                with _parent(destination, create=True) as (to_folder, to_name):
                    try:
                        _copy_open(opened, to_folder, to_name)
                    except FileExistsError:
                        msg = f"{destination} exists"
                        raise PathError(msg) from None
            finally:
                os.close(opened)

    def read_text(self, path: str, limit: int = 4 * 1024 * 1024) -> str:
        """A file of a user is read by its handle, so that neither a pipe in its place holds the
        service up nor a link among its folders leads it to a file of root's."""
        try:
            return read_plain(path, limit).decode("utf-8")
        except OSError as error:
            raise _refused(path, error) from None

    def file_sha256(self, path: str) -> str:
        digest = hashlib.sha256()
        try:
            for block in blocks(path, sys.maxsize):
                digest.update(block)
        except OSError as error:
            raise _refused(path, error) from None
        return digest.hexdigest()

    def replace_text(self, path: str, text: str) -> None:
        """A new file takes the place of the old one in one step, with its owner and rights."""
        with _parent(path) as (folder, name):
            opened = _open_plain(name, folder, path)
            try:
                info = os.fstat(opened)
            finally:
                os.close(opened)
            fresh = f".{name}.prohori"
            with contextlib.suppress(FileNotFoundError):
                os.unlink(fresh, dir_fd=folder)  # left from a power cut
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | posix.O_NOFOLLOW | posix.O_CLOEXEC
            target = os.open(fresh, flags, 0o600, dir_fd=folder)
            try:
                with os.fdopen(target, "wb") as handle:
                    handle.write(text.encode("utf-8"))
                    posix.fchown(handle.fileno(), info.st_uid, info.st_gid)
                    posix.fchmod(handle.fileno(), stat.S_IMODE(info.st_mode))
                os.replace(fresh, name, src_dir_fd=folder, dst_dir_fd=folder)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(fresh, dir_fd=folder)
                raise

    def set_execute_denied(self, path: str, denied: bool) -> None:
        """Take away the right to run a file, or give back what it had. What it had is noted at the
        file itself, and only the three rights to run are ever given back."""
        with _parent(path) as (folder, name):
            fd = _open_plain(name, folder, path)
            try:
                mode = stat.S_IMODE(os.fstat(fd).st_mode)
                if denied:
                    self._set_note(fd, str(mode & 0o111))
                    posix.fchmod(fd, mode & ~0o111)
                else:
                    noted = self._take_note(fd)
                    if noted is not None:
                        posix.fchmod(fd, (mode & 0o777) | (noted & 0o111))
            finally:
                os.close(fd)

    @staticmethod
    def _set_note(fd: int, text: str) -> None:
        posix.setxattr(fd, MODE_ATTRIBUTE, text.encode())

    @staticmethod
    def _take_note(fd: int) -> int | None:
        try:
            noted = int(posix.getxattr(fd, MODE_ATTRIBUTE))
        except (OSError, ValueError):
            return None
        posix.removexattr(fd, MODE_ATTRIBUTE)
        return noted

    def expand_path(self, path: str) -> str:
        """Paths are written out in full on Linux; nothing is replaced."""
        return path

    # ------------------------------------------------------------------ no registry

    def registry_read(self, path: str) -> str | None:
        return None

    def registry_export(self, key: str) -> str:
        msg = f"Linux has no registry ({key})"
        raise PathError(msg)

    def registry_value(self, path: str) -> RegistryData | None:
        return None

    def registry_put(self, path: str, value: RegistryData) -> None:
        msg = f"Linux has no registry ({path})"
        raise PathError(msg)

    def service_start(self, name: str) -> int | None:
        """2 for a unit of systemd that is switched on, 4 for one that is off; ``None`` for one that
        has no such switch, since something else starts it."""
        said = self._run([SYSTEMCTL, "is-enabled", "--", name]).stdout.strip()
        return {"enabled": 2, "enabled-runtime": 2, "disabled": 4, "masked": 4}.get(said)

    def set_service_start(self, name: str, start: int) -> None:
        """Switch a unit on or off. A running one runs on."""
        done = self._run([SYSTEMCTL, "disable" if start == 4 else "enable", "--", name])
        if done.returncode != 0:
            msg = f"systemctl: {(done.stderr or done.stdout).strip()[:200]}"
            raise OSActionError(msg)

    def task_enabled(self, name: str) -> bool | None:
        return None

    def set_task_enabled(self, name: str, *, enabled: bool) -> None:
        msg = f"Linux has no scheduled tasks of Windows ({name})"
        raise PathError(msg)

    def belongs_to_system(self, path: str) -> bool:
        """Whether the file came with a package."""
        self._packages.forget()
        return self._packages(path)

    def registry_delete(self, path: str) -> None:
        msg = f"Linux has no registry ({path})"
        raise PathError(msg)

    # ------------------------------------------------------------------ devices, network, screen

    def network_essentials(self) -> frozenset[str]:
        """The routers and DNS servers. What cannot be read is an error, never "there are none"."""
        found: set[str] = set()
        try:
            routes = (self._root / "proc/net/route").read_text(encoding="ascii").splitlines()[1:]
        except OSError as error:
            raise OSActionError(str(error)) from None
        for line in routes:
            fields = line.split()
            if len(fields) > 7 and fields[1] == "00000000" and fields[2] != "00000000":
                found.add(_route_address(fields[2]))
        for line in (_text(self._root / "proc/net/ipv6_route") or "").splitlines():
            fields = line.split()
            if len(fields) > 4 and int(fields[0] + fields[1], 16) == 0:
                router = ipaddress.IPv6Address(bytes.fromhex(fields[4]))
                if not router.is_unspecified:
                    found.add(str(router))
        for name in ("etc/resolv.conf", "run/systemd/resolve/resolv.conf"):
            for server in _NAMESERVER.findall(_text(self._root / name) or ""):
                with contextlib.suppress(ValueError):
                    found.add(str(ipaddress.ip_address(server.partition("%")[0])))
        return frozenset(found)

    def devices(self) -> list[Device]:
        """What is plugged into USB, from ``/sys``. A keyboard is known by what it says it is."""
        found = []
        top = self._root / "sys/bus/usb/devices"
        try:
            folders = sorted(top.iterdir())
        except OSError:
            return []
        for folder in folders:
            vendor, product = _text(folder / "idVendor"), _text(folder / "idProduct")
            if vendor is None or product is None:
                continue
            kinds = {
                (_text(i / "bInterfaceClass"), _text(i / "bInterfaceProtocol"))
                for i in folders
                if i.name.startswith(folder.name + ":")
            }
            kind = (
                "keyboard"
                if ("03", "01") in kinds
                else "disk"
                if any(c == "08" for c, _ in kinds)
                else "usb"
            )
            found.append(
                Device(
                    id=folder.name,
                    type=kind,
                    name=_text(folder / "product"),
                    vendor_id=vendor.lower(),
                    product_id=product.lower(),
                    bus="usb",
                )
            )
        return found

    def lock_screen(self) -> None:
        if self._lock is not None:
            self._lock()
            return
        try:
            done = self._run([LOGINCTL, "lock-sessions"])
        except FileNotFoundError:
            msg = "loginctl is missing, so the screen cannot be locked"
            raise OSActionError(msg) from None
        if done.returncode != 0:
            msg = " ".join(done.stderr.split())[:200] or "the screen could not be locked"
            raise OSActionError(msg)
