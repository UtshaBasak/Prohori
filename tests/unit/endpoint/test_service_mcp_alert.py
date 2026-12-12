# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service's side of the MCP proxy's alert (step 50b): checked, recorded, raised as
PRH-WIN-012, and limited per hour."""

from pathlib import Path

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.mcp.alerts import problem
from prohori.endpoint.os import FakeOS
from prohori.endpoint.policy import load_policy
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore
from prohori.endpoint.service import core as core_module
from tests.unit.endpoint.sensor_fakes import T0

KEY = MemoryKeyStore(b"m" * 32)
USER = Caller(user="S-1-5-21-1-1001", elevated=False, pid=4400)
ALERT = {
    "server": "notes",
    "why": "its tools changed since they were approved: read_note",
    "changed": ["read_note"],
    "new": [],
}


def test_an_alert_is_recorded_and_raised(tmp_path: Path) -> None:
    machine = FakeOS(start=T0)
    with AuditLog(tmp_path / "audit", clock=machine.now, keys=KEY, fsync=False) as log:
        core = ServiceCore(machine, log, builtin())
        client = LoopbackClient(core.handle, USER)
        assert client.send("mcp_alert", **ALERT).ok
        records = list(read_records(tmp_path / "audit"))
        (mcp,) = [r for r in records if r["kind"] == "mcp"]
        assert mcp["data"]["server"] == "notes"
        assert mcp["data"]["user"] == USER.user
        alerts = [r["data"]["rule"] for r in records if r["kind"] == "alert"]
        assert alerts == ["PRH-WIN-012"]
        bad = client.send("mcp_alert", server="notes")
        assert not bad.ok


def test_alerts_are_limited_per_hour(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(core_module, "MCP_ALERTS_PER_HOUR", 2)
    machine = FakeOS(start=T0)
    with AuditLog(tmp_path / "audit", clock=machine.now, keys=KEY, fsync=False) as log:
        client = LoopbackClient(ServiceCore(machine, log, builtin()).handle, USER)
        assert client.send("mcp_alert", **ALERT).ok
        assert client.send("mcp_alert", **ALERT).ok
        limited = client.send("mcp_alert", **ALERT)
        assert not limited.ok
        assert "too many" in limited.message
        machine.advance(3601)
        assert client.send("mcp_alert", **ALERT).ok


@pytest.mark.parametrize(
    ("args", "fault"),
    [
        ({"server": "s"}, "fields"),
        ({"server": "s", "why": "w", "extra": 1}, "fields"),
        ({"server": "", "why": "w"}, "server"),
        ({"server": "s", "why": 5}, "why"),
        ({"server": "s", "why": "w", "changed": "x"}, "changed"),
        ({"server": "s", "why": "w", "tools": [1]}, "tools"),
        ({"server": "s", "why": "w", "new": ["x"] * 51}, "new"),
    ],
)
def test_malformed_alerts(args: dict[str, object], fault: str) -> None:
    found = problem(args)
    assert found is not None
    assert fault in found


def test_the_policy_holds_the_allow_lists(tmp_path: Path) -> None:
    file = tmp_path / "policy.yml"
    file.write_text(
        "version: 1\nguard:\n  mcp:\n"
        "    - {server: files, tool: read_file, paths: ['C:/work']}\n"
        "    - {server: web, hosts: [example.com]}\n"
        "    - {server: shell, tool: run, deny: true}\n",
        encoding="utf-8",
    )
    rules = load_policy(file).guard_mcp_rules
    assert [(r.server, r.tool, r.deny) for r in rules] == [
        ("files", "read_file", False),
        ("web", "*", False),
        ("shell", "run", True),
    ]
    assert rules[0].paths == ("C:/work",)
