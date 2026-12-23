# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The firewall's log and what is done about a computer that probes (step 66b)."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.sensors.firewalllog import MAX_READ, BlockedLog, parse_line
from prohori.endpoint.service import ServiceCore

HEAD = "#Version: 1.5\n#Software: Microsoft Windows Firewall\n#Fields: date time action\n\n"
BAN = """version: 1
mode: enforce
playbooks:
  - id: probing
    when: {rule: PRH-SPREAD-004}
    do: [block_address]
    mode: enforce
    ttl: 15m
"""


def line(source: str, port: int, *, action: str = "DROP", way: str = "RECEIVE") -> str:
    return (
        f"2026-12-24 09:00:00 {action} TCP {source} 192.168.1.5 50000 {port} "
        f"60 S 1 0 64240 - - - {way} 4\n"
    )


def test_only_blocked_incoming_packets_are_read() -> None:
    found = parse_line(line("192.168.1.66", 445))
    assert found is not None
    assert found["source"]["ip"] == "192.168.1.66"
    assert found["destination"]["port"] == 445
    for other in (
        line("192.168.1.66", 445, action="ALLOW"),
        line("192.168.1.66", 445, way="SEND"),
        line("192.168.1.66", 445).replace("192.168.1.5", "224.0.0.251"),
        line("192.168.1.66", 445).replace("192.168.1.66", "nobody"),
        line("192.168.1.66", 99999),
        line("127.0.0.1", 445),
        "#Fields: x",
        "",
    ):
        assert parse_line(other) is None, other


class Rig:
    def __init__(self, folder: Path, policy: str = "version: 1\n") -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.file = folder / "pfirewall.log"
        self.file.write_text(HEAD, encoding="ascii")
        (folder / "policy.yml").write_text(policy, encoding="utf-8")
        keys = MemoryKeyStore(b"f" * 32)
        self.log = AuditLog(folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.blocked = BlockedLog(self.file, self.machine.now)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            policy_file=folder / "policy.yml",
            blocked_log=self.blocked,
        )
        self.core.start()
        self.tick()

    def tick(self) -> None:
        self.machine.advance(2)
        self.core.tick()

    def write(self, *lines: str) -> None:
        with self.file.open("a", encoding="ascii") as file:
            file.writelines(lines)
        self.tick()

    def alerts(self) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == "alert"]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path, BAN)
    yield made
    made.log.close()


def test_a_computer_that_tries_many_ports_is_alerted_and_blocked_for_a_while(rig: Rig) -> None:
    rig.write(*(line("192.168.1.66", port) for port in range(100, 114)))
    assert rig.alerts() == []
    rig.write(line("192.168.1.66", 200))
    (alert,) = rig.alerts()
    assert (alert["rule"], alert["entities"]) == ("PRH-SPREAD-004", {"source.ip": "192.168.1.66"})
    assert {r.remote_address for r in rig.machine.firewall_rules()} == {"192.168.1.66"}
    rig.machine.advance(16 * 60)
    rig.core.tick()
    assert rig.machine.firewall_rules() == []


@pytest.mark.parametrize("address", ["192.168.1.1", "fe80::1"])
def test_the_router_is_alerted_and_never_blocked(rig: Rig, address: str) -> None:
    rig.write(*(line(address, port) for port in range(100, 120)))
    assert [a["rule"] for a in rig.alerts()] == ["PRH-SPREAD-004"]
    assert rig.machine.firewall_rules() == []


def test_many_computers_at_once(rig: Rig) -> None:
    rig.write(*(line(f"198.51.100.{n}", 22) for n in range(1, 21)))
    assert [a["rule"] for a in rig.alerts()] == ["PRH-SPREAD-005"]


def test_the_file_is_followed_when_it_is_replaced_missing_or_flooded(tmp_path: Path) -> None:
    machine = FakeOS()
    file = tmp_path / "pfirewall.log"
    log = BlockedLog(file, machine.now)
    assert log.poll() == []
    assert log.status()["state"] == "Windows Firewall writes no log"
    file.write_text(HEAD + line("192.0.2.1", 1), encoding="ascii")
    assert len(log.poll()) == 1  # a log switched on later is read from its start
    file.write_text(line("192.0.2.1", 2), encoding="ascii")
    assert [e.destination.port for e in log.poll() if e.destination] == [2]
    half = line("192.0.2.1", 3)
    with file.open("a", encoding="ascii") as handle:
        handle.write(half[:20])
    assert log.poll() == []
    with file.open("a", encoding="ascii") as handle:
        handle.write(half[20:])
    assert len(log.poll()) == 1
    with file.open("a", encoding="ascii") as handle:
        handle.write(line("192.0.2.1", 4) * (2 * MAX_READ // len(half)))
    assert len(log.poll()) == 2000
    assert log.status()["skipped_bytes"] > 0
    file.unlink()
    file.mkdir()
    assert log.poll() == []
    assert "could not be read" in log.status()["state"]


def test_old_lines_are_not_read(rig: Rig) -> None:
    old = BlockedLog(rig.file, rig.machine.now)
    rig.write(*(line("192.168.1.66", port) for port in range(100, 105)))
    assert old.poll() == []
