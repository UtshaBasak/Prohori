# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What is plugged in (step 73a), on made-up devices; no test reads this PC's list."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint import devices
from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.devices import DeviceState, Kind, Plugged, kind_of, model_of, shown_name
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore

OWN = Plugged(Kind.KEYBOARD, "VID_0001&PID_0001", "Keyboard at the PC")
STICK = Plugged(Kind.KEYBOARD, "VID_0666&PID_0001", "HID Keyboard Device")
DOCK = Plugged(Kind.KEYBOARD, "VID_0002&PID_0001", "Dock")
GRAPHICS = Plugged(Kind.CARD, "VEN_0003&DEV_0001", "Graphics")
CARD = Plugged(Kind.CARD, "VEN_0666&DEV_0002", "Card")
DISK = Plugged(Kind.DISK, "DISK&VEN_EXAMPLE", "Stick")
LOCK = """\
version: 1
mode: enforce
playbooks:
  - id: new-keyboard
    when: {rule: PRH-DEV-001}
    do: [lock_screen]
    mode: enforce
"""


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.devices: tuple[Plugged, ...] = (OWN, GRAPHICS)
        self.log: AuditLog | None = None
        (folder / "policy.yml").write_text(LOCK, encoding="utf-8")
        self.core = self.start()

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.log.close()
        keys = MemoryKeyStore(b"p" * 32)
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            policy_file=self.folder / "policy.yml",
            devices=lambda: DeviceState(self.devices, self.machine.locked),
        )
        self.core.start()
        return self.core

    def look(self, *devices: Plugged, after: float = 1) -> None:
        self.machine.advance(after)
        self.devices = devices
        assert self.core.device_watch is not None
        self.core.device_watch.run("every")

    def records(self, kind: str) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == kind]

    def alerts(self) -> list[str]:
        return [r["rule"] for r in self.records("alert")]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    made.look(OWN, GRAPHICS, after=3)
    made.look(OWN, GRAPHICS, after=60)
    yield made
    if made.log is not None:
        made.log.close()


def test_the_keyboard_to_sign_in_with_never_locks(rig: Rig) -> None:
    rig.look(GRAPHICS)
    rig.look(OWN, GRAPHICS)  # pulled out and plugged in again
    rig.start()
    rig.look(GRAPHICS, after=3)
    rig.look(OWN, GRAPHICS, after=100)
    assert rig.alerts() == []
    assert not rig.machine.locked
    assert len(rig.records("devices")) == 1


def test_a_new_keyboard_locks_once_and_is_known_after_that(rig: Rig) -> None:
    rig.look(OWN, GRAPHICS, STICK)
    assert rig.alerts() == ["PRH-DEV-001"]
    assert rig.machine.locked
    rig.machine.locked = False  # signed in again
    rig.look(OWN, GRAPHICS)
    rig.look(OWN, GRAPHICS, STICK)
    rig.start()
    rig.look(STICK, after=100)
    assert rig.alerts() == ["PRH-DEV-001"]
    assert not rig.machine.locked


def test_a_keyboard_added_while_the_pc_was_off_does_not_lock(rig: Rig) -> None:
    rig.start()
    rig.look(DOCK, GRAPHICS, after=3)
    rig.look(DOCK, GRAPHICS, STICK, after=20)  # comes late while the PC starts
    assert rig.alerts() == ["PRH-DEV-003"] * 2
    assert not rig.machine.locked


@pytest.mark.parametrize(("locked", "rule"), [(True, "PRH-DEV-002"), (False, "PRH-DEV-003")])
def test_a_card_counts_more_while_the_screen_is_locked(rig: Rig, locked: bool, rule: str) -> None:
    rig.machine.locked = locked
    rig.look(OWN, GRAPHICS, CARD)
    assert rig.alerts() == [rule]


def test_a_new_disk_is_told_once(rig: Rig) -> None:
    rig.look(OWN, DISK)
    rig.look(OWN)
    rig.look(OWN, DISK)
    assert rig.alerts() == ["PRH-DEV-003"]


def test_many_at_once_do_not_flood_and_a_keyboard_comes_first(rig: Rig) -> None:
    disks = [Plugged(Kind.DISK, f"DISK&{n}") for n in range(300)]
    rig.look(OWN, *disks, STICK)
    assert rig.alerts() == ["PRH-DEV-001"] + ["PRH-DEV-003"] * 9
    assert len(rig.records("devices")) == 3


def test_a_pc_without_such_devices_has_a_baseline_too(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.look(after=3)
    rig.look(STICK, after=60)
    assert rig.alerts() == ["PRH-DEV-001"]
    assert rig.log is not None
    rig.log.close()


def test_a_list_that_cannot_be_read_is_no_change(rig: Rig) -> None:
    watch = rig.core.device_watch
    assert watch is not None
    watch.look = lambda: None
    rig.look()

    def broken() -> DeviceState:
        msg = "gone"
        raise OSError(msg)

    watch.look = broken
    rig.look()
    assert "gone" in str(watch.status())
    assert rig.alerts() == []


KEYBOARD = "{4D36E96B-E325-11CE-BFC1-08002BE10318}"
NETWORK = "{4d36e972-e325-11ce-bfc1-08002be10318}"
STORAGE = "{4d36e967-e325-11ce-bfc1-08002be10318}"


@pytest.mark.parametrize(
    ("device_id", "class_id", "kind"),
    [
        (r"HID\VID_046D&PID_C232\7&1", KEYBOARD, Kind.KEYBOARD),
        (r"ACPI\PNP0303\4&1", KEYBOARD, Kind.KEYBOARD),
        (r"TERMINPUT_BUS\UMB\2&1", KEYBOARD, None),
        (r"ROOT\KEYBOARD\0000", KEYBOARD, None),
        (r"PCI\VEN_10DE&DEV_1F9D\4&1", "", Kind.CARD),
        (r"PCI\VEN_10EC&DEV_8168\4&1", NETWORK, Kind.CARD),
        (r"USB\VID_0B95&PID_1790\0001", NETWORK, Kind.NETWORK),
        (r"ROOT\NET\0000", NETWORK, None),
        (r"USBSTOR\DISK&VEN_X\1", STORAGE, Kind.DISK),
        (r"USB\VID_0001&PID_0001\1", "{other}", None),
    ],
)
def test_which_devices_count(device_id: str, class_id: str, kind: Kind | None) -> None:
    assert kind_of(device_id, class_id) is kind


@pytest.mark.parametrize(
    ("device_id", "model"),
    [
        (r"HID\VID_046D&PID_C232&MI_01&COL02\7&1", "VID_046D&PID_C232"),
        (r"pci\ven_10de&dev_1f9d&subsys_1&rev_a1\4&1", "VEN_10DE&DEV_1F9D"),
        (r"ACPI\PNP0303\4&1", "PNP0303"),
        ("ODD", "ODD"),
    ],
)
def test_the_model_does_not_depend_on_the_socket(device_id: str, model: str) -> None:
    assert model_of(device_id) == model


def test_names_are_text_only() -> None:
    assert shown_name("@oem1.inf,%x%;Good Name;(Maker,1,2)") == "Good Name"
    assert shown_name("bad\x1b[2J") == "bad?[2J"
    assert shown_name("@file,%x%") == "@file,%x%"


def test_tests_cannot_read_the_pc() -> None:
    with pytest.raises(AssertionError, match="made-up"):
        devices.read()
