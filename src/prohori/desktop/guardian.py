# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The background service in the app: switching the protection on, pausing it and taking it away
(ADR-0201). The Windows installer brings the service's build along, in a folder beside the app.
"""

import filecmp
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from prohori.cli import service as service_cli
from prohori.desktop.updates import numbers
from prohori.endpoint.sensors.sysmon import Plan, SysmonState, plan
from prohori.endpoint.service.layout import DEFAULT_LAYOUT, EXE_NAME, ServiceState
from prohori.version import __version__

FOLDER = "service"


def brought_along() -> Path | None:
    """The folder of the service's build that came with the app, if one did."""
    folder = Path(sys.executable).parent / FOLDER
    return folder if (folder / EXE_NAME).is_file() else None


def swappable(folder: Path) -> bool:
    """Whether a program of the user may change what lies in ``folder``. The installer puts it where
    only administrators may; an unpacked archive lies where everything of the user may write."""
    try:
        with tempfile.TemporaryFile(dir=folder):
            return True
    except OSError:
        return False


@dataclass
class Guardian:
    """How it stands with the service, and what is needed to change that."""

    query: Callable[[], ServiceState] = field(default_factory=lambda: service_cli.query_service)
    build: Callable[[], Path | None] = brought_along
    user: Callable[[], str | None] = service_cli.current_user
    sysmon: Callable[[], SysmonState] = field(default_factory=lambda: service_cli.query_sysmon)

    def installed(self) -> Path | None:
        """The program of the service that is installed."""
        state = self.query()
        return DEFAULT_LAYOUT.installed(state.command_line) if state.installed else None

    def warning(self) -> str:
        """What to say before the build beside the app is started as administrator."""
        folder = self.build()
        if folder is None or not swappable(folder):
            return ""
        return (
            " The files for this lie in a folder that every program of yours may change, and a "
            "harmful one could have done so. Go on only if you just unpacked them, or use "
            "Prohori's installer, which puts them where only an administrator may."
        )

    def outdated(self, version: str) -> bool:
        """Whether the service that runs is older than this app, or another build of the same
        version than the one that came along; unknown counts as no."""
        found, ours = numbers(version), numbers(__version__)
        return bool(found) and (found < ours or (found == ours and self._another_build()))

    def _another_build(self) -> bool:
        build, runs = self.build(), self.installed()
        if build is None or runs is None:
            return False
        try:  # the programs hold all of Prohori's code; the comparison is kept until one changes
            return not filecmp.cmp(build / EXE_NAME, runs, shallow=False)
        except OSError:
            return False

    def view(self) -> dict[str, Any]:
        state = self.query()
        running = state.state == "running"
        step = plan(self.sysmon()) if running else Plan.UNAVAILABLE
        return {
            "installed": state.installed,
            "running": running,
            #: Whether a button can do it: it is there already, or its build came along.
            "can": state.installed or self.build() is not None,
            #: Only a build that came along can take the place of the one that runs.
            "can_update": state.installed and self.build() is not None,
            "sysmon": running and step in (Plan.INSTALL, Plan.ENABLE_AND_INSTALL),
        }
