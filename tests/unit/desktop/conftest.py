# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""No test of the app asks the real PC about its service or Sysmon, or meets an app there."""

import sys
import uuid
from datetime import timedelta, timezone

import pytest

from prohori.cli import service as service_cli
from prohori.endpoint.sensors.sysmon import Feature, SysmonState
from prohori.endpoint.service.layout import ServiceState


@pytest.fixture(autouse=True)
def _no_real_service(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DISPLAY", ":0")  # as on a Linux with a screen; no window is opened
    monkeypatch.setattr(service_cli, "query_service", lambda: ServiceState(installed=False))
    monkeypatch.setattr(service_cli, "query_sysmon", lambda: SysmonState(Feature.UNKNOWN))
    monkeypatch.setattr("prohori.ui.server.open_browser", lambda _link: pytest.fail("a browser"))
    if sys.platform == "win32":
        name = f"Local\\Prohori-{uuid.uuid4().hex}"
        monkeypatch.setattr("prohori.desktop.beside_windows.NAME", name)


@pytest.fixture(autouse=True)
def _the_clock_of_dhaka(monkeypatch: pytest.MonkeyPatch) -> None:
    """The tests see another zone than UTC, the same on every PC."""
    monkeypatch.setattr("prohori.ui.clock.ZONE", timezone(timedelta(hours=6)))
