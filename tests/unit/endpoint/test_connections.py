# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Connections by program, programs that wait for calls, and more of the local network (step 86b).
No test reads this PC's connections."""

import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import connections as command
from prohori.endpoint import connections
from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.connections import Row, by_program, only_here
from prohori.endpoint.netstate import NetState, Wifi
from prohori.endpoint.os import FakeOS
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore
from prohori.intel.formats import ListType, ParsedList
from prohori.intel.store import IntelStore
from prohori.schema import Event

TOOL = "C:\\Users\\me\\AppData\\Roaming\\tool.exe"
SHOP = "C:\\Program Files\\Shop\\shop.exe"
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def waits(program: str = TOOL, port: int = 4444, here: str = "0.0.0.0", pid: int = 7) -> Row:  # noqa: S104 - a made-up row
    return Row(pid, program, port, here)


def talks(program: str, there: str, port: int = 443, pid: int = 7) -> Row:
    return Row(pid, program, 50000, "192.0.2.5", there, port)


def test_rows_become_programs() -> None:
    rows = [
        waits(SHOP, 80),
        waits(SHOP, 81, "127.0.0.1"),
        waits(SHOP, 82, "::1"),
        talks(SHOP, "203.0.113.9", pid=8),
        talks(SHOP.upper(), "203.0.113.9"),
        talks(TOOL, "127.0.0.1"),
    ]
    shop, tool = by_program(rows)
    assert (shop.pids, shop.open_ports, shop.own_ports) == ({7, 8}, {80}, {81, 82})
    assert shop.peers == {("203.0.113.9", 443)}
    assert (tool.open_ports, tool.peers) == (set(), set())
    assert only_here("::1")
    assert only_here("fe80::1%4") is False
    assert only_here("nonsense") is False


@pytest.fixture
def shown(monkeypatch: pytest.MonkeyPatch) -> list[Row]:
    rows: list[Row] = []
    signed = {SHOP: Signature.VALID, TOOL: Signature.NONE}
    monkeypatch.setattr(connections, "read", lambda: rows)
    monkeypatch.setattr(command, "_signature", lambda p: signed.get(p, Signature.UNKNOWN))
    monkeypatch.setattr(command, "_store", lambda: None)
    return rows


def test_the_command(shown: list[Row], monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert "No program is connected" in runner.invoke(app, ["connections"]).output
    shown += [
        waits(SHOP, 80),
        *(talks(SHOP, f"203.0.113.{n}") for n in range(9)),
        waits(TOOL),
        waits("C:\\Windows\\System32\\svchost.exe", 135),
        waits("C:\\Program Files\\Own\\own.exe", 5000, "127.0.0.1"),
        talks("", "2001:db8::7"),
    ]
    text = runner.invoke(app, ["connections"]).output
    assert text.index("tool.exe  (no signature)") < text.index("shop.exe  (signed)")
    assert "waits for calls at port 4444" in text
    assert "and 3 more" in text
    assert "svchost.exe  (part of Windows)" in text
    assert "a program that could not be named" in text
    assert "[2001:db8::7]:443" in text
    assert "own.exe" not in text
    assert "No blocklists yet" in text
    assert "only for this PC: port 5000" in runner.invoke(app, ["connections", "--all"]).output

    store = IntelStore(tmp_path)
    store.save(
        "bad-ones",
        ParsedList(entries=("203.0.113.4",)),
        list_type=ListType.IP,
        origin="import",
        title="made up",
        category="controller",
        sources=("test",),
        retrieved_at=datetime(2026, 12, 25, tzinfo=UTC),
    )
    monkeypatch.setattr(command, "_store", lambda: store)
    text = runner.invoke(app, ["connections"]).output
    assert text.startswith(SHOP)
    assert "ON A BLOCKLIST: 203.0.113.4 (bad-ones: controller)" in text
    rows = json.loads(runner.invoke(app, ["connections", "-f", "json"]).stdout)
    assert rows[0]["connected_to"][4]["listed"] == "bad-ones: controller"


def test_connections_that_cannot_be_read(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse() -> list[Row]:
        raise PermissionError("not allowed")

    monkeypatch.setattr(connections, "read", refuse)
    result = runner.invoke(app, ["connections"])
    assert result.exit_code == 2
    assert "cannot be read" in result.output


def test_tests_cannot_read_this_pc() -> None:
    with pytest.raises(AssertionError, match="tests must not read this PC"):
        connections.read()


# ---------------------------------------------------------------------- the service


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine, self.folder = FakeOS(), folder
        self.rows: list[Row] = []
        self.state = NetState(wifi=Wifi("Home", 3), authorities={"AA" * 20: "Company"})
        self.start()

    def start(self) -> None:
        keys = MemoryKeyStore(b"c" * 32)
        self.log = AuditLog(self.folder, clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            listeners=lambda: self.rows,
            network=lambda: self.state,
            startup_signature=lambda p: Signature.VALID if "signed" in p else Signature.NONE,
        )
        self.core.start()

    def look(self, *rows: Row) -> list[str]:
        self.rows = list(rows)
        self.machine.advance(20)
        assert self.core.listen_watch is not None
        self.core.listen_watch.run("every")
        return self.told()

    def network(self, **changes: object) -> list[str]:
        self.state = replace(self.state, **changes)  # type: ignore[arg-type]
        self.machine.advance(15)
        assert self.core.net_watch is not None
        self.core.net_watch.run("every")
        return self.told()

    def told(self) -> list[str]:
        records = read_records(self.folder)
        return [r["data"]["rule"] for r in records if r["kind"] == "alert"]


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def test_a_new_program_that_waits_is_told_once(rig: Rig) -> None:
    old = waits("C:\\Users\\me\\old.exe", 5000)
    assert rig.look(old, waits(SHOP, 80)) == []
    ordinary = [
        waits(SHOP, 90),
        waits("C:\\Users\\me\\signed.exe"),
        waits("C:\\Users\\me\\own.exe", here="127.0.0.1"),
        waits("D:\\Games\\game.exe"),
        waits("", 445),
        talks("C:\\Users\\me\\talks.exe", "203.0.113.9"),
    ]
    assert rig.look(old, *ordinary) == []
    assert rig.look(old, waits()) == ["PRH-NET-004"]
    assert rig.look(waits(port=4445)) == ["PRH-NET-004"]
    shell = waits("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
    assert rig.look(shell) == ["PRH-NET-004"] * 2
    rig.log.close()
    rig.start()  # what is known is in the audit log
    assert rig.look(old, waits(), shell) == ["PRH-NET-004"] * 2
    rig.log.close()


def test_the_first_look_with_nothing_odd_is_still_the_baseline(rig: Rig) -> None:
    assert rig.look(waits(SHOP, 80)) == []
    assert rig.look(waits()) == ["PRH-NET-004"]
    rig.log.close()


def test_an_open_wifi_is_told_the_first_time(rig: Rig) -> None:
    assert rig.network() == []
    assert rig.network(wifi=Wifi("Cafe", 0)) == ["PRH-LAN-004"]
    assert rig.network(wifi=Wifi("Home", 3)) == ["PRH-LAN-004"]
    assert rig.network(wifi=Wifi("Cafe", 0)) == ["PRH-LAN-004"]
    assert rig.network(wifi=Wifi("Home", 0)) == ["PRH-LAN-004", "PRH-LAN-002"]
    rig.log.close()


def test_who_added_an_authority_and_that_one_is_gone(rig: Rig) -> None:
    rig.network()
    added = "BB" * 20
    key = (
        f"HKLM\\SOFTWARE\\Microsoft\\SystemCertificates\\Root\\Certificates\\{added.lower()}\\Blob"
    )
    event = Event.model_validate(
        {
            "timestamp": rig.machine.now(),
            "log_source": "sysmon",
            "event": {"action": "registry.value_set", "category": "registry", "outcome": "success"},
            "process": {"pid": 9, "name": "tool.exe", "executable": TOOL},
            "registry": {"path": key},
            "raw": "made up",
        }
    )
    rig.core.feed([event])
    known = {**(rig.state.authorities or {}), added: "Strange"}
    assert rig.network(authorities=known) == ["PRH-LAN-003"]
    assert rig.core.recent[-1]["entities"]["process.executable"] == TOOL
    assert rig.network(authorities={added: "Strange"}) == ["PRH-LAN-003", "PRH-LAN-005"]
    rig.machine.advance(600)
    known = {added: "Strange", "CC" * 20: "Later"}
    assert rig.network(authorities=known)[-1] == "PRH-LAN-003"
    assert "process.executable" not in rig.core.recent[-1]["entities"]
    rig.log.close()
