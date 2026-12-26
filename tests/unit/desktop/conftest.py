# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""No test of the app asks the real PC about its service or Sysmon."""

import pytest

from prohori.cli import service as service_cli
from prohori.endpoint.sensors.sysmon import Feature, SysmonState
from prohori.endpoint.service.layout import ServiceState


@pytest.fixture(autouse=True)
def _no_real_service(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DISPLAY", ":0")  # as on a Linux with a screen; no window is opened
    monkeypatch.setattr(service_cli, "query_service", lambda: ServiceState(installed=False))
    monkeypatch.setattr(service_cli, "query_sysmon", lambda: SysmonState(Feature.UNKNOWN))
