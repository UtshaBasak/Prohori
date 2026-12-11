# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Snapshot and rollback of real registry keys and user environment variables (step 49a).

Runs only on a disposable GitHub Windows runner (see ``conftest.py``): it creates and deletes a
key under ``HKCU\\Software`` and a user environment variable, both with random names.
"""

import secrets
import sys

assert sys.platform == "win32"

from collections.abc import Iterator
from pathlib import Path

import pytest

from prohori.endpoint.guard.registry import (
    ENVIRONMENT_KEYS,
    REG_BINARY,
    REG_DWORD,
    REG_EXPAND_SZ,
    REG_MULTI_SZ,
    REG_QWORD,
    REG_SZ,
    Value,
    WinRegistry,
)
from prohori.endpoint.guard.snapshot import SnapshotStore, _delete_tree
from prohori.endpoint.guard.touches import Touch, TouchKind


@pytest.fixture
def registry() -> WinRegistry:
    return WinRegistry()


@pytest.fixture
def key(registry: WinRegistry) -> Iterator[str]:
    name = f"HKEY_CURRENT_USER\\Software\\ProhoriLiveTest-{secrets.token_hex(4)}"
    yield name
    _delete_tree(registry, name)


@pytest.fixture
def variable(registry: WinRegistry) -> Iterator[str]:
    name = f"PROHORI_LIVE_TEST_{secrets.token_hex(4).upper()}"
    yield name
    registry.delete_value(ENVIRONMENT_KEYS["user"], name)


def test_a_real_key_round_trip(registry: WinRegistry, key: str, tmp_path: Path) -> None:
    registry.set_value(key, "", Value(REG_SZ, "default"))
    registry.set_value(key, "Text", Value(REG_EXPAND_SZ, "%TEMP%\\x"))
    registry.set_value(key, "Number", Value(REG_DWORD, 7))
    registry.set_value(key, "Big", Value(REG_QWORD, 2**40))
    registry.set_value(key + "\\Sub", "Bytes", Value(REG_BINARY, b"\x00\x01\xff"))
    registry.set_value(key + "\\Sub", "Lines", Value(REG_MULTI_SZ, ["a", "b"]))
    before = {
        "": registry.values(key),
        "Sub": registry.values(key + "\\Sub"),
    }
    store = SnapshotStore(tmp_path, registry=registry)
    snapshot = store.take([Touch(TouchKind.REGISTRY, key)])
    assert snapshot.items[0].kept

    registry.set_value(key, "Number", Value(REG_DWORD, 8))
    registry.delete_value(key, "Text")
    registry.set_value(key, "Extra", Value(REG_SZ, "new"))
    registry.delete_value(key + "\\Sub", "Bytes")
    registry.set_value(key + "\\Added\\Deeper", "X", Value(REG_SZ, "1"))
    assert store.status(snapshot.id)[0].state == "changed"

    done = store.rollback(snapshot.id)
    assert done.outcomes[0].result == "restored", done.outcomes
    assert {"": registry.values(key), "Sub": registry.values(key + "\\Sub")} == before
    assert registry.subkeys(key) == ["Sub"]
    assert store.status(snapshot.id)[0].state == "as before"


def test_a_real_key_the_agent_created_is_removed(
    registry: WinRegistry, key: str, tmp_path: Path
) -> None:
    store = SnapshotStore(tmp_path, registry=registry)
    snapshot = store.take([Touch(TouchKind.REGISTRY, key)])
    registry.set_value(key + "\\Sub", "X", Value(REG_SZ, "1"))
    assert store.rollback(snapshot.id).outcomes[0].result == "restored"
    assert registry.values(key) is None


def test_a_real_user_environment_variable(
    registry: WinRegistry, variable: str, tmp_path: Path
) -> None:
    store = SnapshotStore(tmp_path, registry=registry)
    environment = ENVIRONMENT_KEYS["user"]
    created = store.take([Touch(TouchKind.ENVIRONMENT, f"user:{variable}")])
    registry.set_value(environment, variable, Value(REG_SZ, "agent"))
    assert store.rollback(created.id).outcomes[0].result == "restored"
    assert variable not in (registry.values(environment) or {})

    registry.set_value(environment, variable, Value(REG_EXPAND_SZ, "%USERPROFILE%\\old"))
    changed = store.take([Touch(TouchKind.ENVIRONMENT, f"user:{variable}")])
    registry.set_value(environment, variable, Value(REG_SZ, "agent"))
    assert store.rollback(changed.id).outcomes[0].result == "restored"
    assert (registry.values(environment) or {})[variable] == Value(
        REG_EXPAND_SZ, "%USERPROFILE%\\old"
    )
