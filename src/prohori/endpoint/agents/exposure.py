# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Who else can reach an agent's files and model servers (step 51a). Read-only.

- :func:`writers`: which other users may change a file. On Windows from the file's access list
  (Everyone, Users, Authenticated Users, Guests, INTERACTIVE or anonymous logons allowed to
  write, append, delete it or change its access list); elsewhere from its mode bits.
- :func:`listeners`: which local model servers listen on every network interface (``0.0.0.0``
  or ``::``) rather than only on this PC (``127.0.0.1``), from the PC's listening sockets.
- :func:`open_address`: whether an address setting such as ``OLLAMA_HOST`` opens a server to
  the network.

The parts that read the PC are small and replaced in tests; the decisions are pure.
"""

# ruff: noqa: PTH116
import ipaddress
import os
import stat
from collections.abc import Iterable
from dataclasses import dataclass

#: How the user's own environment (``HKCU\\Environment``) is named in findings.
USER_ENVIRONMENT = "your user environment"
#: How the PC's environment is named.
PC_ENVIRONMENT = "the PC's environment"

#: Groups that hold other people (well-known SIDs).
OTHERS = {
    "S-1-1-0": "Everyone",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-32-545": "Users",
    "S-1-5-32-546": "Guests",
    "S-1-5-4": "INTERACTIVE",
    "S-1-5-7": "ANONYMOUS LOGON",
}
FILE_WRITE_DATA = 0x2
FILE_APPEND_DATA = 0x4
DELETE = 0x10000
WRITE_DAC = 0x40000
WRITE_OWNER = 0x80000
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000
WRITE_BITS = (
    FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_ALL
    | GENERIC_WRITE
)
ACCESS_ALLOWED = 0
ACCESS_DENIED = 1
INHERIT_ONLY = 0x8


@dataclass(frozen=True)
class Ace:
    """One entry of a Windows access list."""

    kind: int
    flags: int
    mask: int
    sid: str


def others_who_write(aces: Iterable[Ace] | None) -> list[str]:
    """The groups of other people an access list lets change the file. ``None`` is a missing
    access list, which lets everyone do anything."""
    if aces is None:
        return ["Everyone"]
    granted: dict[str, int] = {}
    denied: dict[str, int] = {}
    for ace in aces:
        if ace.flags & INHERIT_ONLY or ace.sid not in OTHERS:
            continue  # applies only to what is created inside it, or to someone trusted
        if ace.kind == ACCESS_DENIED:
            denied[ace.sid] = denied.get(ace.sid, 0) | (ace.mask & ~granted.get(ace.sid, 0))
        elif ace.kind == ACCESS_ALLOWED:
            granted[ace.sid] = granted.get(ace.sid, 0) | (ace.mask & ~denied.get(ace.sid, 0))
    return [OTHERS[sid] for sid in OTHERS if granted.get(sid, 0) & WRITE_BITS]


def writers(path: str) -> list[str] | None:
    """Who other than the owner (and administrators) may change ``path``; ``None`` when it
    could not be read."""
    try:
        info = os.stat(path)
    except OSError:
        return None
    if getattr(info, "st_file_attributes", None) is not None:  # Windows: the access list
        try:
            from prohori.endpoint.agents import windows

            aces: list[Ace] | None = windows.aces(path)  # type: ignore[attr-defined,unused-ignore]
            return others_who_write(aces)
        except Exception:  # no pywin32, or the access list is unreadable
            return None
    found = []
    if info.st_mode & stat.S_IWGRP:
        found.append("the file's group")
    if info.st_mode & stat.S_IWOTH:
        found.append("everyone")
    return found


# ---------------------------------------------------------------- model servers


@dataclass(frozen=True)
class Listener:
    """A listening TCP socket and the program that holds it."""

    address: str
    port: int
    program: str


#: Local model servers, by their programs' names (lower case, without ``.exe``).
MODEL_SERVERS = {
    "ollama": "Ollama",
    "ollama app": "Ollama",
    "lm studio": "LM Studio",
    "lms": "LM Studio",
    "llmster": "LM Studio",
    "llama-server": "llama.cpp server",
}
#: Their usual ports, used when the program's name cannot be read.
MODEL_PORTS = {11434: "Ollama", 1234: "LM Studio"}


def is_open(address: str) -> bool:
    """Whether a listening address takes connections from other computers."""
    host = address.strip().strip("[]")
    if host in {"", "*", "0.0.0.0", "::"}:  # noqa: S104 - the point is to find these
        return True
    if host.casefold() == "localhost":
        return False
    try:
        return not ipaddress.ip_address(host.split("%")[0]).is_loopback
    except ValueError:
        return True  # a host name: whatever it resolves to, not only this PC


def open_address(value: str) -> bool:
    """Whether an ``OLLAMA_HOST``-style setting (``0.0.0.0``, ``http://0.0.0.0:11434``,
    ``:11434``) makes the server listen beyond this PC. An empty host means the default."""
    text = value.strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if text.startswith("["):
        host = text[1 : text.find("]")] if "]" in text else text[1:]
    elif text.count(":") == 1:
        host = text.split(":", 1)[0]
    else:
        host = text
    if host == "" and text.startswith(":"):
        return False  # only a port: Ollama keeps its default host, 127.0.0.1
    return is_open(host)


def model_server(listener: Listener) -> str | None:
    """Which model server a listener is, or ``None``."""
    name = listener.program.casefold().removesuffix(".exe")
    if name in MODEL_SERVERS:
        return MODEL_SERVERS[name]
    if not listener.program:
        return MODEL_PORTS.get(listener.port)
    return None


def listeners() -> list[Listener] | None:
    """The PC's listening TCP sockets; ``None`` when they cannot be read (no psutil)."""
    try:
        import psutil  # in the endpoint extra
    except ImportError:
        return None
    try:
        connections = psutil.net_connections(kind="tcp")
    except (psutil.Error, OSError):
        return None
    names: dict[int, str] = {}
    found = []
    for conn in connections:
        if conn.status != psutil.CONN_LISTEN or not conn.laddr:
            continue
        pid = conn.pid or 0
        if pid and pid not in names:
            try:
                names[pid] = psutil.Process(pid).name()
            except (psutil.Error, OSError):
                names[pid] = ""
        found.append(Listener(conn.laddr.ip, conn.laddr.port, names.get(pid, "")))
    return found
