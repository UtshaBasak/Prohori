# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Settings every test shares."""

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import keyring
import pytest
from keyring.backend import KeyringBackend

from prohori.endpoint.os import linux as linux_backend
from prohori.endpoint.os import windows as windows_backend
from prohori.endpoint.service import core as service_core

# The programs that tests start do not meet an installed service either (tests/startup).
_STARTUP = str(Path(__file__).parent / "startup")
os.environ["PYTHONPATH"] = os.pathsep.join(filter(None, (_STARTUP, os.environ.get("PYTHONPATH"))))

#: Windows-only test modules, left out elsewhere (their platform asserts would fail).
collect_ignore = (
    []
    if sys.platform == "win32"
    else [
        "unit/endpoint/test_service_pipe.py",
        "unit/endpoint/test_service_windows.py",
        "unit/endpoint/test_sensors_windows.py",
        "unit/endpoint/test_checkup_windows.py",
        "unit/desktop/test_beside.py",
    ]
)


@pytest.fixture(autouse=True)
def _no_stored_blocklists(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """Point the blocklist store at an empty directory.

    Blocklists a developer downloaded with ``prohori intel update`` would otherwise reach every
    test that enriches, and change its results.
    """
    directory = tmp_path_factory.mktemp("intel")
    monkeypatch.setenv("PROHORI_INTEL_DIR", str(directory))
    return directory


class MemoryKeyring(KeyringBackend):
    """A credential store in memory, so no test reads or writes the real one."""

    priority = 1

    def __init__(self) -> None:
        super().__init__()  # type: ignore[no-untyped-call]
        self.secrets: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self.secrets.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.secrets[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        self.secrets.pop((service, username), None)


@pytest.fixture(autouse=True)
def memory_keyring() -> Iterator[MemoryKeyring]:
    """Every test gets an empty in-memory credential store (the audit key lives there)."""
    previous = keyring.get_keyring()
    backend = MemoryKeyring()
    keyring.set_keyring(backend)
    try:
        yield backend
    finally:
        keyring.set_keyring(previous)


@pytest.fixture(autouse=True)
def no_real_machine(monkeypatch: pytest.MonkeyPatch) -> None:
    """No unit test may act on the PC it runs on (R8): building the real Windows backend fails,
    so a test that forgets to pass FakeOS or fakes fails instead of suspending or blocking
    something on the developer's machine."""
    monkeypatch.setattr(windows_backend, "REAL_MACHINE_BLOCKED", True)
    monkeypatch.setattr(linux_backend, "REAL_MACHINE_BLOCKED", True)


@pytest.fixture(autouse=True)
def errors_in_the_service_are_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    """The running service writes down that a part of it failed and goes on; a test must see it."""
    monkeypatch.setattr(service_core, "GUARDED", False)


@pytest.fixture(autouse=True)
def no_real_guard_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """The AI-agent guard keeps its state (snapshots, stagings, the breaker) in a temporary
    folder, never in the developer's ``~/.prohori``, and no test reads or changes the real
    registry through it: snapshots see no registry unless a test passes a fake one."""
    from prohori.endpoint.guard import agentfiles, registry, staging

    folder = tmp_path_factory.mktemp("guard-state")
    home = tmp_path_factory.mktemp("guard-home")
    monkeypatch.setattr(staging, "default_root", lambda: folder)
    monkeypatch.setattr(agentfiles, "default_home", lambda: str(home))
    monkeypatch.setattr(registry, "REAL_REGISTRY_BLOCKED", True)


@pytest.fixture(autouse=True)
def no_real_service(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test may talk to a Prohori service installed on the PC running the tests: the
    production pipe name is refused, so `respond undo` and friends fall back to what the test
    injected. Real pipe round trips use random names."""
    if sys.platform == "win32":
        from prohori.endpoint.service import pipe

        monkeypatch.setattr(pipe, "PRODUCTION_PIPE_BLOCKED", True)


@pytest.fixture(autouse=True)
def no_real_service_manager(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test may create, start, stop or delete a real service (R8, R12)."""
    from prohori.endpoint.service import linux

    monkeypatch.setattr(linux, "REAL_SERVICE_BLOCKED", True)
    from prohori.endpoint.checkup import posix

    monkeypatch.setattr(posix, "READ_BLOCKED", True)
    from prohori.cli import checkup as checkup_cli
    from prohori.endpoint.checkup import System

    # The tests of the commands describe Windows, wherever they run, unless they say otherwise.
    monkeypatch.setattr(checkup_cli, "this_system", lambda: System.WINDOWS)
    if sys.platform == "win32":
        from prohori.endpoint.service import installer

        monkeypatch.setattr(installer, "SCM_BLOCKED", True)


@pytest.fixture(autouse=True)
def no_real_event_logs(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test may read the event logs of the PC running the tests, or look at or change its
    Sysmon (R8): subscribing to a real channel, checking the real logging settings or calling
    the Sysmon functions fails, so a test that forgets its fakes fails instead of reading the
    developer's Security log. The same goes for the security checkup's readings and fixes."""
    if sys.platform == "win32":
        # Whoever develops Prohori may use it, too: no test meets the service that is installed.
        from prohori.endpoint.service import installer
        from prohori.endpoint.service.layout import ServiceState

        monkeypatch.setattr(installer, "query", lambda: ServiceState(installed=False))
        from prohori.endpoint.sensors import winevent

        monkeypatch.setattr(winevent, "SUBSCRIBE_BLOCKED", True)
        from prohori.endpoint.sensors import sysmon_windows

        monkeypatch.setattr(sysmon_windows, "SYSMON_BLOCKED", True)
        from prohori.endpoint.checkup import windows as checkup_windows

        monkeypatch.setattr(checkup_windows, "COLLECT_BLOCKED", True)
        from prohori.endpoint.checkup import harden_windows

        monkeypatch.setattr(harden_windows, "HARDEN_BLOCKED", True)
        from prohori.endpoint.lookback import places_windows

        monkeypatch.setattr(places_windows, "READ_BLOCKED", True)
        from prohori.endpoint import keys_windows

        monkeypatch.setattr(keys_windows, "START_BLOCKED", True)


@pytest.fixture(autouse=True)
def no_real_camera_notes(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test may read who used this PC's camera (R8)."""
    from prohori.endpoint import senses

    monkeypatch.setattr(senses, "READ_BLOCKED", True)
    from prohori.endpoint import netstate

    monkeypatch.setattr(netstate, "READ_BLOCKED", True)
    from prohori.endpoint import bootstate

    monkeypatch.setattr(bootstate, "READ_BLOCKED", True)
    from prohori.endpoint import drivers

    monkeypatch.setattr(drivers, "READ_BLOCKED", True)
    from prohori.endpoint import devices

    monkeypatch.setattr(devices, "READ_BLOCKED", True)
    from prohori.endpoint import connections, drives, journal, programs, router

    monkeypatch.setattr(programs, "READ_BLOCKED", True)
    monkeypatch.setattr(router, "ASK_BLOCKED", True)
    monkeypatch.setattr(connections, "READ_BLOCKED", True)
    monkeypatch.setattr(drives, "READ_BLOCKED", True)
    monkeypatch.setattr(journal, "READ_BLOCKED", True)


@pytest.fixture(autouse=True)
def no_real_admin_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test may raise a real administrator prompt or run the administrator step on the PC
    running the tests (R12): a test that forgets to fake ``run_admin`` fails instead."""
    from prohori.cli import service as service_cli

    def refuse(*_args: object) -> int:
        msg = "tests must fake prohori.cli.service.run_admin"
        raise AssertionError(msg)

    monkeypatch.setattr(service_cli, "run_admin", refuse)
    if sys.platform == "win32":
        from prohori.endpoint.service import elevate

        monkeypatch.setattr(elevate, "RELAUNCH_BLOCKED", True)
        from prohori.endpoint.service import winservice

        # and nothing is written to the PC's event log
        monkeypatch.setattr(winservice, "log_error", lambda _text: None)
