# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service's main loop, and what each Windows service control means for it.

The pywin32 class in :mod:`~prohori.endpoint.service.winservice` is a thin shell: it hands every
control to :meth:`ServiceRunner.control` and runs :meth:`ServiceRunner.run`. All the decisions
are here, in plain Python, so they are tested on every OS.

- **Controls.** Stop, shutdown and preshutdown end the loop; a power ``suspend`` and the
  automatic ``resume`` record sleep and wake. Windows sends a second resume event when a user is
  present; it is ignored, so a wake is recorded once.
- **Every way out writes one ``stop`` record:** a stop from Windows, a shutdown, a ``stop`` sent
  over the pipe, or an error. Only a kill or a power cut leaves none, and that is exactly what
  the next start reports as a gap.
"""

import os
import threading
from collections.abc import Callable, Sequence
from enum import StrEnum
from typing import Protocol

from prohori.endpoint.audit import AuditLog, FileKeyStore
from prohori.endpoint.os import OperatingSystem
from prohori.endpoint.service.core import ServiceCore
from prohori.endpoint.service.layout import Layout
from prohori.rules import CompiledRule, builtin_rules_dir, load_rules

#: Windows service control codes and power events (winsvc.h, pbt.h), kept here so the mapping
#: is tested without pywin32.
SERVICE_CONTROL_STOP = 1
SERVICE_CONTROL_SHUTDOWN = 5
SERVICE_CONTROL_POWEREVENT = 13
SERVICE_CONTROL_PRESHUTDOWN = 15
PBT_APMSUSPEND = 4
PBT_APMRESUMESUSPEND = 7
PBT_APMRESUMEAUTOMATIC = 18


class Control(StrEnum):
    STOP = "stop"
    SHUTDOWN = "shutdown"
    SLEEP = "sleep"
    WAKE = "wake"
    IGNORE = "ignore"


def classify(control: int, event_type: int = 0) -> Control:
    """What a service control (and, for power controls, its event type) means."""
    if control == SERVICE_CONTROL_STOP:
        return Control.STOP
    if control in {SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_PRESHUTDOWN}:
        return Control.SHUTDOWN
    if control == SERVICE_CONTROL_POWEREVENT:
        if event_type == PBT_APMSUSPEND:
            return Control.SLEEP
        if event_type == PBT_APMRESUMEAUTOMATIC:
            return Control.WAKE
    return Control.IGNORE


class Server(Protocol):
    def start(self) -> None:
        """Start serving requests."""

    def stop(self) -> None:
        """Stop serving and release the pipe."""


class ServiceRunner:
    """Builds the core and the server when the service starts, then ticks until told to stop."""

    def __init__(
        self,
        open_core: Callable[[], ServiceCore],
        open_server: Callable[[ServiceCore], Server],
        *,
        tick_seconds: float = 1.0,
    ) -> None:
        self.open_core = open_core
        self.open_server = open_server
        self.tick_seconds = tick_seconds
        self.core: ServiceCore | None = None
        self.reason = "stopped"
        self._stop = threading.Event()

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    def request_stop(self, reason: str) -> None:
        """End the loop; the first reason given is the one recorded."""
        if not self._stop.is_set():
            self.reason = reason
            self._stop.set()

    def control(self, control: int, event_type: int = 0) -> Control:
        """Handle one control from Windows (called on the service control thread)."""
        kind = classify(control, event_type)
        if kind is Control.STOP:
            self.request_stop("stopped by Windows or an administrator")
        elif kind is Control.SHUTDOWN:
            self.request_stop("the PC is shutting down or restarting")
        elif kind in {Control.SLEEP, Control.WAKE} and self.core is not None:
            self.core.on_power(kind.value)
        return kind

    def run(self) -> None:
        """Run until stopped. The audit log is closed on the way out, whatever happened."""
        core = self.open_core()
        self.core = core
        server: Server | None = None
        try:
            core.start()
            server = self.open_server(core)
            server.start()
            while not self._stop.wait(self.tick_seconds):
                core.tick()
                if core.stop_requested:
                    self.request_stop("stopped by an administrator over the pipe")
        except BaseException as error:
            self.request_stop(f"failed: {type(error).__name__}")
            raise
        finally:
            try:
                if server is not None:
                    server.stop()
            finally:
                core.on_stop(self.reason)
                core.audit.close()


def builtin_rules() -> list[CompiledRule]:
    return [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]


def open_core(
    machine: OperatingSystem,
    layout: Layout,
    *,
    rules: Sequence[CompiledRule] | None = None,
    outside_code: Sequence[str] = (),
    fsync: bool = True,
) -> ServiceCore:
    """The core of the installed service: its audit log, signed with the key file, its policy
    file and its quarantine folders, all in ``layout``. ``outside_code`` lists modules the
    service loaded from outside its install folder (there should be none); any are recorded."""
    audit = AuditLog(
        layout.audit_dir,
        clock=machine.now,
        keys=FileKeyStore(layout.key_file),
        copy_dir=layout.checkpoint_dir,
        fsync=fsync,
    )
    try:
        core = ServiceCore(
            machine,
            audit,
            builtin_rules() if rules is None else rules,
            policy_file=layout.policy_file,
            engine_options={
                "quarantine_dir": str(layout.quarantine_dir),
                "snapshot_dir": str(layout.snapshot_dir),
                "own_pids": frozenset({os.getpid()}),
            },
        )
    except BaseException:
        audit.close()
        raise
    if outside_code:
        audit.append(
            "note",
            {
                "event": "code loaded from outside the install folder",
                "count": len(outside_code),
                "paths": list(outside_code)[:20],
            },
        )
    return core
