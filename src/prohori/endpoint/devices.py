# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What is plugged into this PC (step 73a, ADR-0137). Read-only.

Only devices that matter for an attack count: keyboards, since a stick can pretend to be one and
type; cards on the PCI bus (also through Thunderbolt), since they can read the memory; and network
cards and disks on USB.
"""

import re
import sys
from dataclasses import dataclass
from enum import StrEnum

#: Set by the tests' autouse fixture: no test may read this PC (R8).
READ_BLOCKED = False


class Kind(StrEnum):
    KEYBOARD = "keyboard"
    #: May read the memory without asking the processor.
    CARD = "card"
    NETWORK = "network card"
    DISK = "disk"


@dataclass(frozen=True)
class Plugged:
    kind: Kind
    #: Maker and product, as the device claims them. The serial number is left out.
    model: str
    name: str = ""


@dataclass(frozen=True)
class DeviceState:
    devices: tuple[Plugged, ...]
    #: Whether the screen is locked, ``None`` when that is not known.
    locked: bool | None = None


#: Windows' numbers for the classes of devices.
_KEYBOARD = "{4d36e96b-e325-11ce-bfc1-08002be10318}"
_NETWORK = "{4d36e972-e325-11ce-bfc1-08002be10318}"
_DISK = "{4d36e967-e325-11ce-bfc1-08002be10318}"
_MODEL = re.compile(r"(?:VID|VEN)_\w{4}&(?:PID|DEV)_\w{4}")
#: Where keyboards of flesh and blood hang; those of remote sessions and virtual ones do not count.
_REAL_KEYBOARDS = ("HID", "USB", "ACPI", "BTHENUM", "BTHLE")


def kind_of(device_id: str, class_id: str) -> Kind | None:
    bus = device_id.partition("\\")[0].upper()
    class_id = class_id.casefold()
    if class_id == _KEYBOARD:
        return Kind.KEYBOARD if bus in _REAL_KEYBOARDS else None
    if bus == "PCI":
        return Kind.CARD
    if class_id == _NETWORK and bus == "USB":
        return Kind.NETWORK
    if class_id == _DISK and bus in {"USBSTOR", "SCSI"}:
        return Kind.DISK
    return None


def model_of(device_id: str) -> str:
    """What stays the same when the device is put into another socket."""
    parts = device_id.upper().split("\\")
    found = _MODEL.search(device_id.upper())
    return (found.group() if found else parts[1] if len(parts) > 1 else parts[0])[:120]


def shown_name(text: str) -> str:
    """The name in a device's entry (``@file,%word%;Name;(more)``), without what is no text."""
    name = text.split(";")[1] if text.startswith("@") and ";" in text else text
    return "".join(c if c.isprintable() else "?" for c in name)[:100]


def read() -> DeviceState | None:
    if READ_BLOCKED:
        msg = "tests must not read this PC; pass a made-up DeviceState"
        raise AssertionError(msg)
    if sys.platform != "win32":
        return None
    else:  # the type checker skips one branch on each platform
        from prohori.endpoint import devices_windows

        return devices_windows.read()
