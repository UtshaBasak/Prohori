# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Windows registry as the guard's snapshots see it: keys, typed values, subkeys.

Snapshots read and restore registry keys and environment variables (which Windows keeps in the
registry) through the small :class:`Registry` interface: :class:`WinRegistry` on Windows
(``winreg``), :class:`FakeRegistry` in tests, so no unit test touches a real registry.

Key names are written the way people and tools write them (``HKCU\\Software\\App``,
``HKCU:\\Software\\App``, ``Registry::HKEY_CURRENT_USER\\Software\\App``) and kept in one form,
``HKEY_CURRENT_USER\\Software\\App``, by :func:`parse_key`.
"""

import base64
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Protocol

#: Value types (``winreg.REG_*``).
REG_NONE = 0
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_MULTI_SZ = 7
REG_QWORD = 11

_ROOTS = {
    "hkcu": "HKEY_CURRENT_USER",
    "hkey_current_user": "HKEY_CURRENT_USER",
    "hklm": "HKEY_LOCAL_MACHINE",
    "hkey_local_machine": "HKEY_LOCAL_MACHINE",
    "hkcr": "HKEY_CLASSES_ROOT",
    "hkey_classes_root": "HKEY_CLASSES_ROOT",
    "hku": "HKEY_USERS",
    "hkey_users": "HKEY_USERS",
}
_PROVIDER_PREFIXES = ("microsoft.powershell.core\\registry::", "registry::")
#: Where Windows keeps environment variables, per scope.
ENVIRONMENT_KEYS = {
    "user": "HKEY_CURRENT_USER\\Environment",
    "machine": (
        "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"
    ),
}


def parse_key(text: str) -> str | None:
    """The key in canonical form, or ``None`` when ``text`` is not a registry key."""
    key = text.strip().strip("\"'").replace("/", "\\")
    lowered = key.lower()
    for prefix in _PROVIDER_PREFIXES:
        if lowered.startswith(prefix):
            key = key[len(prefix) :]
            break
    root, _, rest = key.partition("\\")
    root = root.removesuffix(":")
    canonical = _ROOTS.get(root.lower())
    if canonical is None:
        return None
    parts = [p for p in rest.split("\\") if p]
    return "\\".join([canonical, *parts])


def encode(kind: int, data: object) -> Any:  # noqa: ANN401 - JSON value
    """A value's data as JSON: bytes as ``{"base64": ...}``, everything else as it is."""
    if isinstance(data, bytes | bytearray):
        return {"base64": base64.b64encode(bytes(data)).decode("ascii")}
    return data


def decode(kind: int, data: object) -> object:
    if isinstance(data, dict) and "base64" in data:
        return base64.b64decode(str(data["base64"]))
    if kind == REG_MULTI_SZ and isinstance(data, list):
        return [str(item) for item in data]
    return data


@dataclass
class Value:
    kind: int
    data: object


class Registry(Protocol):
    """What snapshots need from the registry. Names are canonical (:func:`parse_key`)."""

    def values(self, key: str) -> dict[str, Value] | None:
        """The key's values by name (``""`` is the default value), or ``None`` if no such key."""

    def subkeys(self, key: str) -> list[str]:
        """The names of the key's subkeys (empty when the key does not exist)."""

    def set_value(self, key: str, name: str, value: Value) -> None:
        """Set a value, creating the key if needed."""

    def delete_value(self, key: str, name: str) -> None:
        """Remove a value; nothing happens if it is not there."""

    def create_key(self, key: str) -> None:
        """Create the key (and its parents)."""

    def delete_key(self, key: str) -> None:
        """Remove a key that has no subkeys; nothing happens if it is not there."""


@dataclass
class FakeRegistry:
    """An in-memory registry for tests: canonical key name (any letter case) to its values."""

    keys: dict[str, dict[str, Value]] = field(default_factory=dict)

    def _find(self, key: str) -> str | None:
        lowered = key.lower()
        return next((k for k in self.keys if k.lower() == lowered), None)

    def values(self, key: str) -> dict[str, Value] | None:
        found = self._find(key)
        if found is None:
            return None
        return {name: Value(v.kind, v.data) for name, v in self.keys[found].items()}

    def subkeys(self, key: str) -> list[str]:
        prefix = key.lower() + "\\"
        names = {k[len(prefix) :].split("\\")[0] for k in self.keys if k.lower().startswith(prefix)}
        return sorted(names)

    def set_value(self, key: str, name: str, value: Value) -> None:
        self.create_key(key)
        found = self._find(key)
        assert found is not None  # noqa: S101 - just created
        self.keys[found][name] = Value(value.kind, value.data)

    def delete_value(self, key: str, name: str) -> None:
        found = self._find(key)
        if found is not None:
            self.keys[found].pop(name, None)

    def create_key(self, key: str) -> None:
        parts = key.split("\\")
        for end in range(2, len(parts) + 1):
            partial = "\\".join(parts[:end])
            if self._find(partial) is None:
                self.keys[partial] = {}

    def delete_key(self, key: str) -> None:
        found = self._find(key)
        if found is None:
            return
        if self.subkeys(found):
            raise OSError(f"{found} has subkeys")
        del self.keys[found]


class WinRegistry:  # pragma: no cover - Windows only; the live tests use it
    """The real registry (the 64-bit view)."""

    def __init__(self) -> None:
        import winreg

        self._winreg = winreg
        self._view = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)

    def _split(self, key: str) -> tuple[Any, str]:
        root, _, rest = key.partition("\\")
        return getattr(self._winreg, root), rest

    def values(self, key: str) -> dict[str, Value] | None:
        winreg = self._winreg
        root, rest = self._split(key)
        try:
            handle = winreg.OpenKey(root, rest, 0, winreg.KEY_READ | self._view)
        except FileNotFoundError:
            return None
        with handle:
            found: dict[str, Value] = {}
            for index in _counter():
                try:
                    name, data, kind = winreg.EnumValue(handle, index)
                except OSError:
                    break
                found[name] = Value(kind, data)
            return found

    def subkeys(self, key: str) -> list[str]:
        winreg = self._winreg
        root, rest = self._split(key)
        try:
            handle = winreg.OpenKey(root, rest, 0, winreg.KEY_READ | self._view)
        except FileNotFoundError:
            return []
        names: list[str] = []
        with handle:
            for index in _counter():
                try:
                    names.append(winreg.EnumKey(handle, index))
                except OSError:
                    break
        return names

    def set_value(self, key: str, name: str, value: Value) -> None:
        winreg = self._winreg
        root, rest = self._split(key)
        with winreg.CreateKeyEx(root, rest, 0, winreg.KEY_WRITE | self._view) as handle:
            winreg.SetValueEx(handle, name, 0, value.kind, value.data)

    def delete_value(self, key: str, name: str) -> None:
        winreg = self._winreg
        root, rest = self._split(key)
        try:
            with winreg.OpenKey(root, rest, 0, winreg.KEY_SET_VALUE | self._view) as handle:
                winreg.DeleteValue(handle, name)
        except FileNotFoundError:
            return

    def create_key(self, key: str) -> None:
        winreg = self._winreg
        root, rest = self._split(key)
        winreg.CreateKeyEx(root, rest, 0, winreg.KEY_WRITE | self._view).Close()

    def delete_key(self, key: str) -> None:
        winreg = self._winreg
        root, rest = self._split(key)
        try:
            winreg.DeleteKeyEx(root, rest, self._view, 0)
        except FileNotFoundError:
            return


def _counter() -> Iterator[int]:
    index = 0
    while True:
        yield index
        index += 1


#: Set by the unit tests' autouse fixture: no unit test reads or changes the real registry.
REAL_REGISTRY_BLOCKED = False


def system_registry() -> Registry | None:
    """The real registry on Windows, else ``None`` (also while tests block it)."""
    if REAL_REGISTRY_BLOCKED:
        return None
    if sys.platform == "win32":  # pragma: no cover - Windows only
        return WinRegistry()
    else:  # both branches written out, so mypy checks each platform
        return None


def announce_environment_change() -> None:  # pragma: no cover - Windows only
    """Tell running programs that environment variables changed (``WM_SETTINGCHANGE``)."""
    if sys.platform == "win32":
        _broadcast_environment()


def _broadcast_environment() -> None:  # pragma: no cover - Windows only
    import ctypes

    hwnd_broadcast, wm_settingchange, abort_if_hung = 0xFFFF, 0x001A, 0x0002
    result = ctypes.c_ulong()
    getattr(ctypes, "windll").user32.SendMessageTimeoutW(  # noqa: B009 - Windows only
        hwnd_broadcast,
        wm_settingchange,
        0,
        "Environment",
        abort_if_hung,
        1000,
        ctypes.byref(result),
    )
