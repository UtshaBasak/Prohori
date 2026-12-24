# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""New drivers and their signers (step 72b), on made-up drivers; no test reads this PC's list."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint import drivers
from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.drivers import Driver, driver_path
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore

MS, MAKER, STRANGER = "Microsoft Windows", "Example Graphics", "Unknown Tools"


def driver(name: str, signer: str = "", digest: str = "") -> Driver:
    return Driver(name, f"C:\\Windows\\System32\\drivers\\{name}.sys", signer, digest)


PC = [driver("disk", MS), driver("gpu", MAKER), driver("old", "", "aa")]


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.drivers: list[Driver] | None = PC
        self.log: AuditLog | None = None
        self.core = self.start()

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.log.close()
        keys = MemoryKeyStore(b"d" * 32)
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(self.machine, self.log, builtin(), drivers=lambda: self.drivers)
        self.core.start()
        return self.core

    def look(self, *new: Driver) -> None:
        """New drivers take the place of those with the same name."""
        self.machine.advance(300)
        names = {d.name for d in new}
        if self.drivers is not None:
            self.drivers = [d for d in self.drivers if d.name not in names] + list(new)
        assert self.core.driver_watch is not None
        self.core.driver_watch.run("every")

    def records(self, kind: str) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == kind]

    def alerts(self) -> list[str]:
        return [r["rule"] for r in self.records("alert")]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    made.look()
    yield made
    if made.log is not None:
        made.log.close()


def test_the_first_look_is_a_baseline_and_is_remembered(rig: Rig) -> None:
    rig.look()
    rig.start()
    rig.look()
    assert rig.alerts() == []
    assert len(rig.records("drivers")) == 1
    assert rig.core.driver_watch is not None
    assert rig.core.driver_watch.status()["unsigned"] == 1


def test_an_unsigned_driver_is_alerted_once(rig: Rig) -> None:
    rig.look(driver("evil", "", "bb"))
    rig.look()
    rig.drivers = PC
    rig.look()
    rig.look(driver("evil", "", "bb"))  # it comes and goes
    assert rig.alerts() == ["PRH-DRV-002"]
    rig.look(driver("evil", "", "cc"))  # another file
    rig.look(driver("disk", "", "dd"))  # in the place of a signed one
    assert rig.alerts() == ["PRH-DRV-002"] * 3


def test_an_update_by_a_known_signer_is_nothing(rig: Rig) -> None:
    rig.look(driver("gpu", MS), driver("gpu2", MAKER))
    assert rig.alerts() == []


def test_a_known_driver_with_a_new_signer_is_alerted(rig: Rig) -> None:
    rig.look(driver("gpu", STRANGER))
    rig.look(driver("disk", STRANGER))  # known by now
    assert rig.alerts() == ["PRH-DRV-003"]


def test_a_new_maker_is_told_once(rig: Rig) -> None:
    rig.look(driver("a", STRANGER), driver("b", STRANGER))
    rig.look(driver("c", STRANGER))
    assert rig.alerts() == ["PRH-DRV-004"]


def test_many_at_once_do_not_flood_and_the_worst_comes_first(rig: Rig) -> None:
    signed = [driver(f"s{n}", f"Maker {n}") for n in range(300)]
    rig.look(*signed, *(driver(f"u{n}", "", f"{n}") for n in range(4)))
    assert rig.alerts() == ["PRH-DRV-002"] * 4 + ["PRH-DRV-004"] * 6
    rig.start()
    rig.look()
    assert len(rig.alerts()) == 10


def test_a_list_that_cannot_be_read_is_no_change(rig: Rig) -> None:
    rig.drivers = None
    rig.look()

    def broken() -> list[Driver]:
        msg = "gone"
        raise OSError(msg)

    assert rig.core.driver_watch is not None
    rig.core.driver_watch.look = broken
    rig.look()
    assert "gone" in str(rig.core.driver_watch.status())
    assert rig.alerts() == []


@pytest.mark.parametrize(
    ("image", "path"),
    [
        ("", r"C:\Windows\System32\drivers\x.sys"),
        (r"System32\drivers\a.sys", r"C:\Windows\System32\drivers\a.sys"),
        (r"\SystemRoot\System32\a.sys", r"C:\Windows\System32\a.sys"),
        (r"%SystemRoot%\a.sys", r"C:\Windows\a.sys"),
        (r"\??\C:\Program Files\a.sys", r"C:\Program Files\a.sys"),
        (r'"D:\a.sys"', r"D:\a.sys"),
        (r"\\server\a.sys", r"\\server\a.sys"),
    ],
)
def test_the_ways_windows_writes_a_path(image: str, path: str) -> None:
    assert driver_path("x", image, r"C:\Windows") == path


def test_tests_cannot_read_the_pc() -> None:
    with pytest.raises(AssertionError, match="made-up"):
        drivers.read()
