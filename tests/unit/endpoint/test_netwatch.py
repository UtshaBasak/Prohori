# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The local network (step 71a), on made-up states; no test reads this PC's network."""

from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from prohori.endpoint import netstate
from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.netstate import NetState, Wifi, authority_name
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore

ROUTER, THIEF = "02:00:00:00:00:01", "02:00:00:00:00:66"
HOME = NetState("192.0.2.1", ROUTER, wifi=Wifi("Home", 3), authorities={"AA": "Company"})


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.state = HOME
        self.log: AuditLog | None = None
        self.core = self.start()

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.log.close()
        keys = MemoryKeyStore(b"n" * 32)
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(self.machine, self.log, builtin(), network=lambda: self.state)
        self.core.start()
        return self.core

    def look(self, after: float = 15, **changes: object) -> None:
        self.machine.advance(after)
        self.state = replace(self.state, **changes)  # type: ignore[arg-type]
        assert self.core.net_watch is not None
        self.core.net_watch.run("every")

    def alerts(self) -> list[str]:
        records = read_records(self.folder / "audit")
        return [r["data"]["rule"] for r in records if r["kind"] == "alert"]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    made.look()
    yield made
    if made.log is not None:
        made.log.close()


def test_a_router_that_changes_its_hardware_is_alerted(rig: Rig) -> None:
    rig.look()
    rig.look(router_hardware=THIEF, shared_with=("192.0.2.66",))
    rig.look()
    assert rig.alerts() == ["PRH-LAN-001"]


@pytest.mark.parametrize(
    "change",
    [
        {"wifi": Wifi("Cafe", 3)},  # another network with the same address
        {"wifi": None},  # the cable was plugged in
        {"router": "192.0.2.254"},
        {"after": 3600},  # the PC slept; a new router came meanwhile
    ],
)
def test_another_network_or_a_later_stay_is_no_change(rig: Rig, change: dict[str, object]) -> None:
    after = change.pop("after", 15)
    assert isinstance(after, int)
    rig.look(after, router_hardware=THIEF, **change)
    assert rig.alerts() == []


def test_a_known_wifi_without_its_password_is_alerted_once_for_a_stay(rig: Rig) -> None:
    rig.start()
    rig.look(wifi=Wifi("Home", 0))
    rig.look()
    rig.look(wifi=Wifi("Cafe", 0))  # never seen better: only that it is open
    assert rig.alerts() == ["PRH-LAN-002", "PRH-LAN-004"]
    rig.look(wifi=Wifi("Home", 4))
    rig.look(wifi=Wifi("Home", 3))
    assert rig.alerts() == ["PRH-LAN-002", "PRH-LAN-004", "PRH-LAN-002"]


def test_an_added_authority_is_alerted_and_remembered(rig: Rig) -> None:
    rig.look(authorities={"AA": "Company", "BB": "Not nice"})
    rig.start()
    rig.look()
    assert rig.alerts() == ["PRH-LAN-003"]
    rig.look(authorities=None)  # could not be read
    rig.look(authorities={"AA": "Company"})
    rig.look(authorities={"AA": "Company", "BB": "Not nice"})
    assert rig.alerts() == ["PRH-LAN-003", "PRH-LAN-005", "PRH-LAN-003"]


def test_the_name_in_a_certificate() -> None:
    field = b"\x06\x03\x55\x04\x03"
    assert authority_name(b"xx" + field + b"\x0c\x04Test" + b"yy") == "Test"
    assert authority_name(b"\x06\x03\x55\x04\x0a\x13\x03Org") == "Org"
    assert authority_name(field + b"\x0c\x05a\x1b[2J") == "a??2J"
    assert authority_name(field + b"\x0c\x50cut") == "no name"
    assert authority_name(b"") == "no name"


def test_tests_cannot_read_the_pc() -> None:
    with pytest.raises(AssertionError, match="made-up"):
        netstate.read()
