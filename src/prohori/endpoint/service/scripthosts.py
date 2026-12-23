# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which program runs a PowerShell script (step 62b, ADR-0117).

A script-block event says what ran and, in its header, only the id of the process that ran it. The
service looks that process up, so that an alert about a script names a program a playbook can act
on. Windows gives ids to new processes again: one that started after the event is not taken.
"""

from collections.abc import Iterable

from prohori.endpoint.os import OperatingSystem, ProcessEntry
from prohori.schema import Event
from prohori.schema.event import ProcessInfo

SCRIPT_ACTION = "powershell.script_block"


def name_script_hosts(machine: OperatingSystem, events: Iterable[Event]) -> list[Event]:
    """``events``, with the program added to script blocks that carry only a process id."""
    seen: dict[int, ProcessEntry | None] = {}
    return [_named(machine, event, seen) for event in events]


def _named(machine: OperatingSystem, event: Event, seen: dict[int, ProcessEntry | None]) -> Event:
    process = event.process
    if event.event.action != SCRIPT_ACTION or process is None or process.pid is None:
        return event
    if process.name or process.executable:
        return event
    if process.pid not in seen:
        try:
            seen[process.pid] = machine.process(process.pid)
        except Exception:  # a process that cannot be looked at never stops the events
            seen[process.pid] = None
    entry = seen[process.pid]
    if entry is None or entry.ref.started > event.timestamp:
        return event
    named = ProcessInfo(pid=entry.pid, name=entry.name, executable=entry.executable)
    return event.model_copy(update={"process": named})
