# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service's main loop, and what each Windows service control means for it.

The pywin32 class in :mod:`~prohori.endpoint.service.winservice` is a thin shell: it hands every
control to :meth:`ServiceRunner.control` and runs :meth:`ServiceRunner.run`. All the decisions
are here, in plain Python, so they are tested on every OS.

- **Controls.** Stop, shutdown and preshutdown end the loop; a power ``suspend`` and the
  automatic ``resume`` record sleep and wake. Windows sends a second resume event when a user is
  present; it is ignored, so a wake is recorded once.
- **Live events** (step 46): when the runner has sensors, the loop feeds their events to the
  core about every :data:`POLL_SECONDS` and ticks the core once a second in between. A batch
  that fails is recorded and the loop goes on: one bad event must not switch protection off.
- **Every way out writes one ``stop`` record:** a stop from Windows, a shutdown, a ``stop`` sent
  over the pipe, or an error. Only a kill or a power cut leaves none, and that is exactly what
  the next start reports as a gap.
"""

import contextlib
import os
import threading
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from prohori.endpoint.attribution import Attribution
from prohori.endpoint.audit import AuditLog, FileKeyStore
from prohori.endpoint.bootstate import BootState
from prohori.endpoint.checkup import Facts
from prohori.endpoint.checkup.fixes import Hardener, Verify
from prohori.endpoint.connections import Row
from prohori.endpoint.decoys import Kind as DecoyKind
from prohori.endpoint.devices import DeviceState
from prohori.endpoint.drivers import Driver
from prohori.endpoint.journal import Journal
from prohori.endpoint.keys import KeySource
from prohori.endpoint.lookback.places import Autostart, Oddity
from prohori.endpoint.netstate import NetState
from prohori.endpoint.os import OperatingSystem
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.senses import Use
from prohori.endpoint.sensors.firewalllog import BlockedLog
from prohori.endpoint.service.agentwatch import Reading
from prohori.endpoint.service.core import ServiceCore
from prohori.endpoint.service.downloads import Programs
from prohori.endpoint.service.drivewatch import DriveReader
from prohori.endpoint.service.extensionwatch import Look
from prohori.endpoint.service.layout import Layout
from prohori.endpoint.service.messages import Show
from prohori.endpoint.service.shadowwatch import Reader as ShadowReader
from prohori.endpoint.service.startupwatch import Look as StartupLook
from prohori.endpoint.vault import Vault
from prohori.rules import CompiledRule, builtin_rules_dir, load_rules
from prohori.schema import Event

#: Windows service control codes and power events (winsvc.h, pbt.h), kept here so the mapping
#: is tested without pywin32.
SERVICE_CONTROL_STOP = 1
SERVICE_CONTROL_SHUTDOWN = 5
SERVICE_CONTROL_POWEREVENT = 13
SERVICE_CONTROL_PRESHUTDOWN = 15
PBT_APMSUSPEND = 4
PBT_APMRESUMESUSPEND = 7
PBT_APMRESUMEAUTOMATIC = 18
#: How long the loop waits for live events before it looks at the clock again.
POLL_SECONDS = 0.05
#: How long a stop waits for a security fix that is running to finish.
FIX_WAIT_SECONDS = 60.0
#: How long a stop waits for a checkup that is reading (it then records nothing).
CHECKUP_WAIT_SECONDS = 5.0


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


class Sensors(Protocol):
    def start(self) -> None:
        """Start reading."""

    def stop(self) -> None:
        """Stop reading and keep what is needed to go on from here next time."""

    def drain(self, feed: Callable[[list[Event]], None], timeout: float) -> int:
        """Feed what is due, waiting up to ``timeout`` seconds for events."""

    def status(self) -> dict[str, object]:
        """What is read, and what cannot be."""


class ServiceRunner:
    """Builds the core and the server when the service starts, then ticks until told to stop."""

    def __init__(
        self,
        open_core: Callable[[], ServiceCore],
        open_server: Callable[[ServiceCore], Server],
        *,
        open_sensors: Callable[[ServiceCore], Sensors] | None = None,
        tick_seconds: float = 1.0,
        poll_seconds: float = POLL_SECONDS,
    ) -> None:
        self.open_core = open_core
        self.open_server = open_server
        self.open_sensors = open_sensors
        self.tick_seconds = tick_seconds
        self.poll_seconds = poll_seconds
        self.failed_batches = 0
        self.failed_ticks = 0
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
        sensors: Sensors | None = None
        try:
            core.start()
            server = self.open_server(core)
            server.start()
            if self.open_sensors is not None:
                sensors = self.open_sensors(core)
                core.sensor_status = sensors.status
                sensors.start()
            next_tick = time.monotonic() + self.tick_seconds
            while not self._stop.is_set():
                if sensors is not None:
                    self._feed(core, sensors)
                else:
                    self._stop.wait(max(0.0, next_tick - time.monotonic()))
                if time.monotonic() >= next_tick:
                    next_tick = time.monotonic() + self.tick_seconds
                    self._tick(core)
                    if core.stop_requested:
                        self.request_stop("stopped by an administrator over the pipe")
        except BaseException as error:
            self.request_stop(f"failed: {type(error).__name__}")
            raise
        finally:
            try:
                try:
                    if sensors is not None:
                        sensors.stop()
                finally:
                    if server is not None:
                        server.stop()
            finally:
                core.stop_checkups(CHECKUP_WAIT_SECONDS)
                core.wait_for_fixes(FIX_WAIT_SECONDS)
                core.on_stop(self.reason)
                core.audit.close()

    def _tick(self, core: ServiceCore) -> None:
        """Each part of a tick is guarded by itself; this is for what none of them foresaw."""
        try:
            core.tick()
        except Exception as error:
            self.failed_ticks += 1
            with contextlib.suppress(Exception):
                core.note("a tick of the service failed", error=type(error).__name__)

    def _feed(self, core: ServiceCore, sensors: Sensors) -> None:
        try:
            sensors.drain(core.feed, self.poll_seconds)
        except Exception as error:  # one bad batch must not switch protection off
            self.failed_batches += 1
            with contextlib.suppress(Exception):  # it may be the audit log that fails
                core.note("live events could not be evaluated", error=type(error).__name__)


def builtin_rules() -> list[CompiledRule]:
    """The built-in rules. Without any the service would run, find nothing and look healthy, so it
    does not start then."""
    found = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]
    if not found:
        raise RuntimeError(f"no built-in rules in {builtin_rules_dir()}; install Prohori again")
    return found


def open_core(
    machine: OperatingSystem,
    layout: Layout,
    *,
    rules: Sequence[CompiledRule] | None = None,
    outside_code: Sequence[str] = (),
    fsync: bool = True,
    hardener: Hardener | None = None,
    verify: Verify | None = None,
    checkup: Callable[[], Facts] | None = None,
    agent_files: Callable[[], Reading] | None = None,
    extensions: Callable[[], Look] | None = None,
    programs: Programs | None = None,
    startup: Callable[[], StartupLook] | None = None,
    startup_signature: Callable[[str], Signature] | None = None,
    startup_judge: Callable[[Autostart], Oddity | None] | None = None,
    blocked_log: Path | None = None,
    senses: Callable[[], list[Use]] | None = None,
    network: Callable[[], NetState | None] | None = None,
    boot: Callable[[], BootState | None] | None = None,
    drivers: Callable[[], list[Driver] | None] | None = None,
    booted: Callable[[], datetime] | None = None,
    devices: Callable[[], DeviceState | None] | None = None,
    screen: Show | None = None,
    decoys: Callable[[], Mapping[str, DecoyKind]] | None = None,
    shadows: ShadowReader | None = None,
    pasted: Callable[[], Mapping[str, str]] | None = None,
    windows_names: Callable[[], Collection[str]] | None = None,
    drives: DriveReader | None = None,
    journal: Journal | None = None,
    written: Callable[[], Mapping[str, int]] = dict,
    keyboard: KeySource | None = None,
    blocklists: Callable[[], Path | None] | None = None,
    listeners: Callable[[], list[Row]] | None = None,
    vouch: Callable[[str], Signature] | None = None,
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
        lock_file=layout.audit_lock,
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
                "signature": startup_signature or vouch,
            },
            hardener=hardener,
            verify=verify,
            checkup=checkup,
            agent_files=agent_files,
            extensions=extensions,
            programs=programs,
            vault=Vault(layout.vault_dir, machine.now),
            startup=startup,
            startup_signature=startup_signature,
            startup_judge=startup_judge,
            senses=senses,
            network=network,
            boot=boot,
            drivers=drivers,
            booted=booted,
            devices=devices,
            blocked_log=BlockedLog(blocked_log, machine.now) if blocked_log else None,
            attribution=Attribution(machine),
            screen=screen,
            decoys=decoys,
            shadows=shadows,
            pasted=pasted,
            windows_names=windows_names,
            drives=drives,
            journal=journal,
            written=written,
            keyboard=keyboard,
            blocklists=blocklists,
            listeners=listeners,
            vouch=vouch,
            watched_file=layout.bookmark_file.with_name("watched.json"),
            seals_file=layout.bookmark_file.with_name("mcp-seals.json"),
            notify_file=layout.notify_file,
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
