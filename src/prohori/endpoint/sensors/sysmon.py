# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Setting up Sysmon with Prohori's configuration (step 46b, ADR-0070): what to do, decided
in plain Python; :mod:`~prohori.endpoint.sensors.sysmon_windows` does it on Windows.

Sysmon is never bundled: Microsoft's Sysinternals terms give no right to redistribute it. It
comes from Windows itself (the built-in optional feature ``Sysmon``, from the March 2026 update
of Windows 11 24H2 and 25H2, and in Windows Server 2025) or is already installed from
Sysinternals by the user.

- **Sysmon already installed** (built-in or Sysinternals): its configuration is replaced with
  Prohori's, after the previous one is saved (``reg export`` of the driver's ``Parameters`` key)
  in Prohori's administrators-only state folder; the first saved copy is never overwritten.
- **Built-in feature present but off:** it is turned on (DISM), then Sysmon is installed with
  Prohori's configuration. When Windows needs a restart first, the user is told to restart and
  run the command again.
- **Neither:** nothing is installed. Downloading Sysmon with ``winget`` would put its program in
  a folder the user (and so any program running as the user) can change, and that program would
  then run as administrator; so the user updates Windows or installs Sysmon from Sysinternals
  and runs the command again.
- **The configuration comes from Prohori's install folder,** which only administrators can
  change, never from a path the caller names.
"""

import os
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PureWindowsPath

from prohori.endpoint.service.layout import binary_of, is_under

#: The configuration's file name, in this package (and so in the frozen build).
CONFIG_NAME = "sysmon-config.xml"
#: The Windows optional feature.
FEATURE = "Sysmon"
#: Where the previous configuration is saved, in the service's state folder.
BACKUP_NAME = "sysmon-before-prohori.reg"


class Feature(StrEnum):
    ENABLED = "enabled"
    DISABLED = "disabled"
    ABSENT = "absent"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class SysmonState:
    """What this PC has: the optional feature, and an installed Sysmon service if any."""

    feature: Feature
    #: The Sysmon service (``Sysmon64`` from Sysinternals on 64-bit Windows), if installed.
    service: str | None = None
    #: Its program, as the service control manager has it.
    binary: str | None = None
    running: bool = False
    #: The Sysmon driver's service name (its configuration is under its ``Parameters`` key).
    driver: str | None = None

    @property
    def installed(self) -> bool:
        return self.service is not None


class Plan(StrEnum):
    #: Replace the configuration of the installed Sysmon.
    RECONFIGURE = "reconfigure"
    #: Install the built-in Sysmon (the feature is on).
    INSTALL = "install"
    #: Turn the feature on, then install.
    ENABLE_AND_INSTALL = "enable_and_install"
    #: Nothing Prohori may install here.
    UNAVAILABLE = "unavailable"


def plan(state: SysmonState) -> Plan:
    if state.installed:
        return Plan.RECONFIGURE
    if state.feature is Feature.ENABLED:
        return Plan.INSTALL
    if state.feature is Feature.DISABLED:
        return Plan.ENABLE_AND_INSTALL
    return Plan.UNAVAILABLE


def describe(state: SysmonState) -> str:
    """The state in plain words."""
    if state.installed:
        kind = "built in to Windows" if state.feature is Feature.ENABLED else "from Sysinternals"
        running = "running" if state.running else "not running"
        return f"Sysmon is installed ({kind}, service {state.service}, {running})."
    if state.feature is Feature.ENABLED:
        return "Sysmon is turned on in Windows but not installed."
    if state.feature is Feature.DISABLED:
        return "Sysmon is not installed; Windows has it built in, ready to turn on."
    if state.feature is Feature.ABSENT:
        return (
            "Sysmon is not installed, and this Windows has no built-in Sysmon (it comes with the "
            "March 2026 update of Windows 11 24H2 and 25H2)."
        )
    return "Whether Sysmon is available could not be checked."


#: The Windows folder (only administrators can change what is in it).
WINDOWS = PureWindowsPath(os.environ.get("SYSTEMROOT", "C:\\Windows"))
_SYSTEM_ROOT_RE = re.compile(r"^(?:%SystemRoot%|\\SystemRoot)(?=\\)", re.IGNORECASE)


def trusted_binary(
    command_line: str | None, windows: PureWindowsPath = WINDOWS
) -> PureWindowsPath | None:
    """The program of Sysmon's service command line, if it is inside the Windows folder."""
    if not command_line:
        return None
    text = _SYSTEM_ROOT_RE.sub(lambda _m: str(windows), binary_of(command_line))
    binary = PureWindowsPath(text)
    if not binary.is_absolute():
        binary = windows / binary
    return binary if is_under(binary, windows) else None


def config_in(root: Path) -> Path | None:
    """Prohori's Sysmon configuration in an install folder (the frozen build keeps package data
    under ``_internal``), or ``None``."""
    relative = Path("prohori") / "endpoint" / "sensors" / CONFIG_NAME
    for candidate in (root / "_internal" / relative, root / relative):
        if candidate.is_file():
            return candidate
    return None


def packaged_config() -> Path:
    """The configuration in this installed package (for tests and the docs)."""
    return Path(__file__).with_name(CONFIG_NAME)
