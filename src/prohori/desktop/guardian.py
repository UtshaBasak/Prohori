# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The background service in the app: switching the protection on, pausing it and taking it away
(ADR-0201). The Windows installer brings the service's build along, in a folder beside the app.
"""

import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from prohori.cli import service as service_cli
from prohori.desktop.updates import numbers
from prohori.endpoint.sensors.sysmon import Plan, SysmonState, plan
from prohori.endpoint.service.layout import EXE_NAME, ServiceState
from prohori.version import __version__

FOLDER = "service"


def brought_along() -> Path | None:
    """The folder of the service's build that came with the app, if one did."""
    folder = Path(sys.executable).parent / FOLDER
    return folder if (folder / EXE_NAME).is_file() else None


@dataclass
class Guardian:
    """How it stands with the service, and what is needed to change that."""

    query: Callable[[], ServiceState] = field(default_factory=lambda: service_cli.query_service)
    build: Callable[[], Path | None] = brought_along
    user: Callable[[], str | None] = service_cli.current_user
    sysmon: Callable[[], SysmonState] = field(default_factory=lambda: service_cli.query_sysmon)

    @staticmethod
    def outdated(version: str) -> bool:
        """Whether the service that runs is older than this app; unknown counts as no."""
        found = numbers(version)
        return bool(found) and found < numbers(__version__)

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
