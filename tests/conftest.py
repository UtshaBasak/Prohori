# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Settings every test shares."""

from collections.abc import Iterator
from pathlib import Path

import keyring
import pytest
from keyring.backend import KeyringBackend

from prohori.endpoint.os import windows as windows_backend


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
