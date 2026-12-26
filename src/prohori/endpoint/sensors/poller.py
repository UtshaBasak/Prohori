# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Process starts by polling, for PCs with neither Sysmon nor process creation auditing
(step 46b, ADR-0070).

Without Sysmon and without Security 4688, Windows logs no process starts at all. Then the hub
lists the running processes about once a second and reports each new one as
``process.created`` (log source ``process-poll``), so the process rules still work.

- **The first list is only a baseline.** Everything already running when polling starts is
  known, not new; otherwise every start of the service would alert on the whole PC.
- **A process is its pid and its start time,** so a reused pid is a new process.
- **The event's time is when it was seen,** not when the process started (that is in
  ``extra.started``): a start time up to a second old would sort behind events already
  evaluated and be dropped as late.
- **What polling misses** is said in the status: programs that run for less than a poll, and
  command lines of processes that end before they are read.
"""

import json
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from prohori.endpoint.os.live import live_processes
from prohori.parsers.sysmon import base_name, split_user
from prohori.schema import Event, event_id

LOG_SOURCE = "process-poll"
#: Most processes reported by one poll (a fork bomb must not flood the rules).
MAX_NEW = 500


@dataclass(frozen=True)
class ProcessInfo:
    """One running process, as a snapshot sees it."""

    pid: int
    started: float  # seconds since the epoch
    name: str | None = None
    executable: str | None = None
    command_line: str | None = None
    parent: int | None = None
    user: str | None = None
    parent_name: str | None = None
    parent_executable: str | None = None


Snapshot = Callable[[], Iterable[ProcessInfo]]


def psutil_snapshot() -> list[ProcessInfo]:
    """The running processes, read with psutil (processes that end meanwhile are skipped)."""
    import psutil  # the endpoint extra

    found: list[ProcessInfo] = []
    fields = ["pid", "create_time", "name", "exe", "cmdline", "ppid", "username"]
    for process in live_processes(psutil):
        try:
            info = process.as_dict(fields)
        except psutil.NoSuchProcess:
            continue
        if info.get("create_time") is None:
            continue
        command = info.get("cmdline")
        found.append(
            ProcessInfo(
                pid=int(info["pid"]),
                started=float(info["create_time"]),
                name=info.get("name"),
                executable=info.get("exe") or None,
                command_line=" ".join(command) if command else None,
                parent=info.get("ppid"),
                user=info.get("username"),
            )
        )
    return found


def created_event(process: ProcessInfo, now: datetime, host: str, log_source: str) -> Event:
    """The ``process.created`` event of a process seen at ``now``."""
    started = datetime.fromtimestamp(process.started, tz=UTC)
    user, domain = split_user(process.user)
    parent = {
        k: v
        for k, v in {
            "pid": process.parent,
            "name": process.parent_name,
            "executable": process.parent_executable,
        }.items()
        if v is not None
    }
    raw = json.dumps(
        {
            "pid": process.pid,
            "started": started.isoformat(),
            "executable": process.executable,
            "command_line": process.command_line,
            "parent": process.parent,
        }
    )
    return Event.model_validate(
        {
            "id": event_id(log_source, now, raw, f"poll:{process.pid}:{process.started}"),
            "timestamp": now,
            "log_source": log_source,
            "event": {"action": "process.created", "category": "process", "outcome": "success"},
            "user": {"name": user},
            "host": host,
            "process": {
                "pid": process.pid,
                "name": process.name or base_name(process.executable),
                "executable": process.executable,
                "command_line": process.command_line,
                "parent": parent or None,
            },
            "raw": raw,
            "extra": {
                k: v
                for k, v in {"started": started.isoformat(), "user_domain": domain}.items()
                if v is not None
            },
        }
    )


class ProcessPoller:
    """Turns successive process lists into ``process.created`` events for new processes."""

    def __init__(self, snapshot: Snapshot = psutil_snapshot, *, host: str | None = None) -> None:
        self.snapshot = snapshot
        self.host = (host or socket.gethostname()).lower()
        self._known: set[tuple[int, float]] | None = None
        self.cut = 0

    def reset(self) -> None:
        """Forget what was seen: the next poll is a baseline again."""
        self._known = None

    def poll(self, now: datetime) -> list[Event]:
        current = {(p.pid, p.started): p for p in self.snapshot()}
        known, self._known = self._known, set(current)
        if known is None:
            return []
        new = sorted((p for key, p in current.items() if key not in known), key=lambda p: p.started)
        if len(new) > MAX_NEW:
            self.cut += len(new) - MAX_NEW
            new = new[:MAX_NEW]
        return [created_event(p, now, self.host, LOG_SOURCE) for p in new]
