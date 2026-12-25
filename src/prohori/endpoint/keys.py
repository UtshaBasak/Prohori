# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which programs asked Windows for the keyboard (step 85c, ADR-0166).

Windows reports three ways to follow what is typed in other programs, as events of its provider
``Microsoft-Windows-Win32k`` (keyword ``AuditApiCalls``): a hook, raw input that also comes in the
background, and asking for the state of the keys again and again. The events say **who** asked and
how. **They hold no key and no text**, and Prohori could not read any from them (R11).

This module knows how those events are laid out; :mod:`.keys_windows` receives them.
"""

import struct
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol


class Way(StrEnum):
    HOOK = "hook"
    RAW_INPUT = "raw input"
    POLLING = "polling"


WORDS = {
    Way.HOOK: "it had Windows call it for every key",
    Way.RAW_INPUT: "it gets every key in the background, and shows no window",
    Way.POLLING: "it asked for the state of the keys again and again in the background",
}

RAW_INPUT_REGISTERED, HOOK_SET, STATE_ASKED = 1001, 1002, 1003
#: ``WH_KEYBOARD`` and ``WH_KEYBOARD_LL``.
_KEYBOARD_HOOKS = frozenset({2, 13})
#: The keyboard among the kinds of input devices, and "also when I am in the background".
_DESKTOP_PAGE, _KEYBOARD, _IN_BACKGROUND = 1, 6, 0x100
#: Asked so often while another program was in front. A shortcut looks now and then.
OFTEN = 100
_RAW = struct.Struct("<IHHIQQQIIIQI")
_THREE = struct.Struct("<III")


@dataclass(frozen=True)
class KeyUse:
    pid: int
    way: Way


class KeySource(Protocol):
    def take(self) -> list[KeyUse]:
        """What was reported since the last call."""

    @property
    def problem(self) -> str:
        """Why nothing is received, empty while it works."""

    def close(self) -> None:
        """End the reporting."""


def use_of(event_id: int, sender: int, data: bytes) -> KeyUse | None:
    """What an event says, or ``None`` when it is about something else than following keys."""
    if event_id == HOOK_SET and len(data) >= 4:
        (kind,) = struct.unpack_from("<I", data)
        return KeyUse(sender, Way.HOOK) if kind in _KEYBOARD_HOOKS else None
    if event_id == RAW_INPUT_REGISTERED and len(data) >= _RAW.size:
        found = _RAW.unpack_from(data)
        page, usage, flags, visible, pid = found[1], found[2], found[3], found[9], found[11]
        keyboard = (page, usage) == (_DESKTOP_PAGE, _KEYBOARD)
        if keyboard and flags & _IN_BACKGROUND and not visible:
            return KeyUse(pid, Way.RAW_INPUT)
        return None
    if event_id == STATE_ASKED and len(data) >= _THREE.size:
        pid, _since, count = _THREE.unpack_from(data)
        return KeyUse(pid, Way.POLLING) if count >= OFTEN else None
    return None
