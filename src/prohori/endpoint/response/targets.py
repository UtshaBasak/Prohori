# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What an action acts on, checked again at the moment of acting.

The decision function (:func:`prohori.endpoint.policy.decide`) only reads the alert. Between the
alert and the action the process can end and the system can hand its id to another program, and an
alert's fields can be missing or wrong, so every check that protects the machine is repeated
here against the machine as it is now:

- **A process** is named by its pid in the alert. Alerts carry no start time, so the process now
  holding that pid is accepted only if it started no later than the alert's first event (give or
  take :data:`START_TOLERANCE`, for rounded times) and its executable (or, failing that, its
  name) matches the alert. Otherwise Windows reused the id and nothing is done.
- **The never-touch list** (R2) is checked on the live process, not only on the alert.
- **Files** under a protected folder are never quarantined.
"""

import ipaddress
import re
from collections.abc import Iterable
from datetime import timedelta

from prohori.endpoint.os import OperatingSystem, ProcessEntry
from prohori.endpoint.pathstyle import is_posix, is_under, path_key, root, separator
from prohori.endpoint.policy import never_touch_reason, process_key
from prohori.endpoint.protected import POSIX_PROTECTED_PATHS
from prohori.schema import Alert

#: How much later than the alert's first event a process may appear to have started. Sources
#: round times (Sysmon logs milliseconds) while the OS gives finer start times, so an alert on a
#: process's own creation can carry a time just before its start. The executable or name must
#: still match, which is what guards against a reused pid.
START_TOLERANCE = timedelta(seconds=1)


class RefusedError(Exception):
    """A safety check stopped the action before anything changed."""


def check_process(entry: ProcessEntry, own_pids: frozenset[int]) -> None:
    """Refuse a live process on the never-touch list, or Prohori's own."""
    reason = never_touch_reason(
        {
            "process.name": entry.name,
            "process.executable": entry.executable or "",
            "process.pid": str(entry.pid),
        }
    )
    if reason is not None:
        raise RefusedError(f"{reason}; Prohori never acts on it")
    if entry.pid in own_pids:
        msg = f"process {entry.pid} is Prohori itself"
        raise RefusedError(msg)


def resolve_process(
    machine: OperatingSystem, alert: Alert, own_pids: frozenset[int]
) -> ProcessEntry:
    """The process the alert names, if it is still the same process and may be touched."""
    entities = alert.entities
    pid_text = entities.get("process.pid", "").strip()
    if not pid_text.isdigit():
        msg = "the alert names no process id, so the process cannot be identified for certain"
        raise RefusedError(msg)
    pid = int(pid_text)
    entry = machine.process(pid)
    if entry is None:
        msg = f"process {pid} has ended"
        raise RefusedError(msg)
    if entry.ref.started > alert.first_seen + START_TOLERANCE:
        msg = (
            f"pid {pid} now belongs to {entry.name}, which started after the alert; "
            "the system reused the id"
        )
        raise RefusedError(msg)
    executable = entities.get("process.executable", "").strip()
    name = entities.get("process.name", "").strip()
    if executable:
        if entry.executable is None or path_key(entry.executable) != path_key(executable):
            msg = f"pid {pid} is now {entry.executable or entry.name}, not {executable}"
            raise RefusedError(msg)
    elif name:
        if process_key(entry.name) != process_key(name):
            msg = f"pid {pid} is now {entry.name}, not {name}"
            raise RefusedError(msg)
    else:
        msg = "the alert names the process only by its id, which is reused"
        raise RefusedError(msg)
    check_process(entry, own_pids)
    return entry


def resolve_address(machine: OperatingSystem, alert: Alert) -> str:
    """The remote address to block: ``destination.ip``, else ``source.ip``. Never one the PC needs:
    blocking the router or DNS server would cut it off, and whoever forges their address in a
    packet could bring that about."""
    for field in ("destination.ip", "source.ip"):
        text = alert.entities.get(field, "").strip()
        if not text:
            continue
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            msg = f"{field} {text!r} is not an IP address"
            raise RefusedError(msg) from None
        if address.is_loopback or address.is_unspecified or address.is_multicast:
            msg = f"{field} {address} is a loopback, unspecified or multicast address"
            raise RefusedError(msg)
        _check_essential(machine, address)
        return str(address)
    msg = "the alert names no address (destination.ip or source.ip)"
    raise RefusedError(msg)


def _check_essential(
    machine: OperatingSystem, address: ipaddress.IPv4Address | ipaddress.IPv6Address
) -> None:
    if address.version == 6 and address.is_link_local:
        msg = f"{address} may be the router; link-local IPv6 addresses are never blocked"
        raise RefusedError(msg)
    try:
        essential = machine.network_essentials()
    except Exception as error:
        msg = f"the router and DNS servers could not be read ({type(error).__name__}), so no block"
        raise RefusedError(msg) from error
    if str(address) in essential:
        msg = f"{address} is this PC's router or DNS server; Prohori never blocks it"
        raise RefusedError(msg)


def behind_link(machine: OperatingSystem, path: str) -> bool:
    """Whether a folder on the way to ``path`` is a link or junction.

    A program may replace a folder of its user with a junction to a system folder. Moving a file
    with administrator rights would follow it, into or out of a folder that program may not touch.
    """
    return machine.crosses_link(root(path), path)


def protected_by(machine: OperatingSystem, path: str, patterns: Iterable[str]) -> str | None:
    """The protected folder ``path`` is in, or ``None``.

    Patterns are folders such as ``%SystemRoot%``; ``*`` stands for any run of characters, so
    ``*\\.git`` protects every Git folder. For a path in the style of Linux and macOS their own
    protected folders are added.
    """
    key, posix = path_key(path), is_posix(path)
    for pattern in (*(POSIX_PROTECTED_PATHS if posix else ()), *patterns):
        expanded = machine.expand_path(pattern)
        folder = expanded.rstrip("/") if posix else path_key(expanded)
        if "*" in folder:
            regex = ".*".join(re.escape(part) for part in folder.split("*"))
            if re.fullmatch(regex + f"(?:{re.escape(separator(key))}.*)?", key, re.DOTALL):
                return pattern
        elif is_under(key, folder):
            return pattern
    return None
